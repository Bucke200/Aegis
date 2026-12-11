"""Analysis OCR tests: stage-aware media rescore with the sha budget guard."""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import Engine, create_engine, delete, func, select, text
from sqlalchemy.orm import Session, sessionmaker

import aegis.pipeline.analysis as analysis_module
from aegis.common.config import get_settings
from aegis.common.events import MediaAnalyzedEvent
from aegis.common.llm_budget import current_day, tokens_used
from aegis.common.models.collected import Account, Item, ItemVip, LlmBudgetUsage
from aegis.common.models.enums import (
    DetectionScope,
    DiscoveredVia,
    InputVariant,
    ItemType,
    MatchSource,
    Source,
)
from aegis.common.models.incidents import Detection, Incident
from aegis.common.models.reference import VIP
from aegis.common.storage import sha256_hex
from aegis.detectors.intent import IntentClassifier
from aegis.pipeline.analysis import AnalysisWorker

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

OCR_THREAT = "I will shoot asha example with a gun tomorrow"
OCR_THREAT_V2 = "I will shoot asha example with a gun tomorrow at the office"
HINDI_OCR_THREAT = "\u0924\u0941\u092e\u094d\u0939\u0947\u0902 \u0917\u094b\u0932\u0940 \u092e\u093e\u0930 \u092c\u0902\u0926\u0942\u0915 \u0918\u0930"

GOOD: dict[str, Any] = {
    "intent": "violent_threat",
    "intent_probs": {
        "none": 0.01,
        "criticism": 0.02,
        "harassment": 0.10,
        "violent_threat": 0.80,
        "incitement": 0.05,
        "doxxing": 0.02,
    },
    "solicitation": "none",
    "target_vip": "Asha Example",
    "specificity": {"location": "office", "time": "tomorrow", "method": None},
    "rationale": "Explicit threat with time and place",
    "spans": [{"text": "shoot asha example"}],
}


class _FakeToxicityScorer:
    model_version = "fake-toxicity-ocr"

    def __init__(self, score: float) -> None:
        self._score = score

    def score(self, text: str) -> float:
        return self._score


class _FakeLlmClient:
    model_version = "fake-llm-ocr"

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls = 0

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls += 1
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class _BarrierLlmClient:
    model_version = "fake-llm-barrier"

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls = 0
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls += 1
        self.entered.set()
        await asyncio.wait_for(self.release.wait(), timeout=30)
        return self.responses.pop(0)


def _setup(
    db_session: Session,
    sink: dict[str, Any],
    *,
    ocr_text: str | None = OCR_THREAT,
    caption: str = "lovely day at the park with friends",
    language: str | None = None,
) -> tuple[VIP, Item]:
    vip = VIP(name=f"Asha Example {uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
    sink.setdefault("vip_ids", []).append(vip.id)
    suffix = uuid.uuid4().hex[:12]
    account = Account(
        source=Source.X,
        platform_account_id=f"wp22-analysis-{suffix}",
        handle="wp22_analysis_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    sink.setdefault("account_ids", []).append(account.id)
    item = Item(
        source=Source.X,
        platform_item_id=f"wp22-analysis-post-{suffix}",
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/wp22-analysis",
        collected_at=datetime(2026, 12, 1, tzinfo=UTC),
        text=caption,
        language=language,
        ocr_text=ocr_text,
        raw={"text": "fixture"},
    )
    db_session.add(item)
    db_session.flush()
    sink.setdefault("item_ids", []).append(item.id)
    db_session.add(
        ItemVip(
            item_id=item.id,
            vip_id=vip.id,
            match_confidence=1.0,
            match_source=MatchSource.ALIAS,
            matched_value="asha example",
        )
    )
    db_session.commit()
    db_session.refresh(item)
    return vip, item


def _cleanup(db_session: Session, sink: dict[str, Any], budget_before: int | None) -> None:
    db_session.rollback()
    item_ids: list[uuid.UUID] = sink.get("item_ids", [])
    account_ids: list[uuid.UUID] = sink.get("account_ids", [])
    vip_ids: list[uuid.UUID] = sink.get("vip_ids", [])
    if item_ids:
        values = [str(item_id) for item_id in item_ids]
        db_session.execute(
            text("DELETE FROM outbox WHERE payload->>'item_id' = ANY(:item_ids)"),
            {"item_ids": values},
        )
        db_session.execute(delete(Detection).where(Detection.item_id.in_(item_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.item_id.in_(item_ids)))
        db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
    if account_ids:
        db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
    if vip_ids:
        db_session.execute(delete(Detection).where(Detection.vip_id.in_(vip_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.vip_id.in_(vip_ids)))
        db_session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
    if budget_before is not None:
        row = db_session.get(LlmBudgetUsage, current_day())
        if row is not None:
            if budget_before == 0:
                db_session.delete(row)
            else:
                row.tokens_used = budget_before
    db_session.commit()


def _budget_used(db_session: Session) -> int:
    db_session.rollback()
    db_session.expire_all()
    return tokens_used(db_session)


def _payload(item_id: uuid.UUID, ocr_text: str | None = OCR_THREAT) -> dict[str, Any]:
    return MediaAnalyzedEvent(item_id=item_id, ocr_text=ocr_text).model_dump(mode="json", by_alias=True)


@DB_REQUIRED
async def test_image_only_threat_ocr_yields_incident(db_session: Session) -> None:
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    client = _FakeLlmClient([GOOD])
    try:
        _vip, item = _setup(db_session, sink)
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        outcome = await worker.handle_media_analyzed(_payload(item.id))

        assert outcome.created is True
        assert outcome.incident_id is not None
        assert outcome.risk_score >= 0.30
        assert outcome.skipped is False

        db_session.rollback()
        db_session.expire_all()
        ocr_detectors = set(
            db_session.execute(
                select(Detection.detector).where(
                    Detection.item_id == item.id,
                    Detection.input_variant == InputVariant.OCR_TEXT,
                )
            ).scalars()
        )
        assert "text_lexicon" in ocr_detectors
        assert "text_intent_llm" in ocr_detectors
        text_count = db_session.execute(
            select(func.count())
            .select_from(Detection)
            .where(Detection.item_id == item.id, Detection.input_variant == InputVariant.TEXT)
        ).scalar_one()
        assert text_count == 0
        stage2 = db_session.execute(
            select(Detection).where(
                Detection.item_id == item.id,
                Detection.detector == "text_intent_llm",
                Detection.input_variant == InputVariant.OCR_TEXT,
            )
        ).scalar_one()
        assert stage2.details["ocr_sha256"] == sha256_hex(OCR_THREAT.encode())
        incident = db_session.execute(select(Incident).where(Incident.item_id == item.id)).scalar_one()
        assert incident.id == outcome.incident_id
    finally:
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_stage2_charged_once_per_aggregate_across_redelivery(db_session: Session) -> None:
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    reserved = get_settings().llm_reserved_tokens_per_call
    client = _FakeLlmClient([GOOD, GOOD, GOOD])
    try:
        _vip, item = _setup(db_session, sink)
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        first = await worker.handle_media_analyzed(_payload(item.id))
        assert client.calls == 1
        assert _budget_used(db_session) - budget_before == reserved

        second = await worker.handle_media_analyzed(_payload(item.id))
        assert second.incident_id == first.incident_id
        assert second.created is False
        assert client.calls == 1
        assert _budget_used(db_session) - budget_before == reserved

        db_session.rollback()
        db_session.expire_all()
        count = db_session.execute(
            select(func.count()).select_from(Detection).where(Detection.item_id == item.id)
        ).scalar_one()

        stored = db_session.get(Item, item.id)
        assert stored is not None
        stored.ocr_text = OCR_THREAT_V2
        db_session.commit()

        third = await worker.handle_media_analyzed(_payload(item.id, OCR_THREAT_V2))
        assert third.incident_id == first.incident_id
        assert client.calls == 2
        assert _budget_used(db_session) - budget_before == 2 * reserved

        db_session.rollback()
        db_session.expire_all()
        assert (
            db_session.execute(
                select(func.count()).select_from(Detection).where(Detection.item_id == item.id)
            ).scalar_one()
            == count
        )
        stage2 = db_session.execute(
            select(Detection).where(
                Detection.item_id == item.id,
                Detection.detector == "text_intent_llm",
                Detection.input_variant == InputVariant.OCR_TEXT,
            )
        ).scalar_one()
        assert stage2.details["ocr_sha256"] == sha256_hex(OCR_THREAT_V2.encode())
    finally:
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_ocr_degraded_marks_only_ocr_rows(db_session: Session) -> None:
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    try:
        _vip, item = _setup(db_session, sink)
        db_session.add(
            Detection(
                scope=DetectionScope.ITEM,
                item_id=item.id,
                vip_id=None,
                detector="text_lexicon",
                model_version="2026.10.1",
                input_variant=InputVariant.TEXT,
                score=0.1,
                details={"threat_class": False},
            )
        )
        db_session.commit()
        worker = AnalysisWorker(toxicity_scorer=_FakeToxicityScorer(0.0))  # type: ignore[arg-type]
        outcome = await worker.handle_media_analyzed(_payload(item.id))

        assert outcome.degraded is True
        db_session.rollback()
        db_session.expire_all()
        rows = db_session.execute(select(Detection).where(Detection.item_id == item.id)).scalars().all()
        ocr_rows = [row for row in rows if row.input_variant == InputVariant.OCR_TEXT]
        text_rows = [row for row in rows if row.input_variant == InputVariant.TEXT]
        assert ocr_rows
        assert text_rows
        assert all(row.details.get("degraded") is True for row in ocr_rows)
        assert all(row.details.get("degraded") is not True for row in text_rows)
    finally:
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_media_analyzed_without_ocr_text_produces_no_ocr_detections(db_session: Session) -> None:
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    client = _FakeLlmClient([GOOD])
    try:
        _vip, item = _setup(db_session, sink, ocr_text=None)
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        outcome = await worker.handle_media_analyzed(_payload(item.id, None))

        assert outcome.skipped is False
        assert client.calls == 0
        db_session.rollback()
        db_session.expire_all()
        count = db_session.execute(
            select(func.count())
            .select_from(Detection)
            .where(Detection.item_id == item.id, Detection.input_variant == InputVariant.OCR_TEXT)
        ).scalar_one()
        assert count == 0
    finally:
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_hindi_ocr_scanned_under_english_caption_language(db_session: Session) -> None:
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    client = _FakeLlmClient([GOOD])
    try:
        _vip, item = _setup(db_session, sink, ocr_text=HINDI_OCR_THREAT, language="en")
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        outcome = await worker.handle_media_analyzed(_payload(item.id, HINDI_OCR_THREAT))

        assert outcome.created is True
        assert client.calls == 1
        db_session.rollback()
        db_session.expire_all()
        lexicon = db_session.execute(
            select(Detection).where(
                Detection.item_id == item.id,
                Detection.detector == "text_lexicon",
                Detection.input_variant == InputVariant.OCR_TEXT,
            )
        ).scalar_one()
        assert lexicon.details["threat_class"] is True
        assert lexicon.score >= 0.35
    finally:
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_concurrent_media_analyzed_charges_stage2_once(db_session: Session) -> None:
    """Two concurrent handlers charge once: the per-process semaphore serializes
    media-analyzed handlers, and the second then sees the aggregate-sha guard."""
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    reserved = get_settings().llm_reserved_tokens_per_call
    client = _BarrierLlmClient([GOOD, GOOD])
    try:
        _vip, item = _setup(db_session, sink)
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        payload = _payload(item.id)
        tasks = [
            asyncio.create_task(worker.handle_media_analyzed(payload)),
            asyncio.create_task(worker.handle_media_analyzed(payload)),
        ]
        calls_before_release = 0
        try:
            await asyncio.wait_for(client.entered.wait(), timeout=30)
            await asyncio.sleep(0.5)
            calls_before_release = client.calls
        finally:
            client.release.set()
        outcomes = await asyncio.gather(*tasks)

        assert calls_before_release == 1
        assert client.calls == 1
        assert _budget_used(db_session) - budget_before == reserved
        assert outcomes[0].incident_id is not None
        assert outcomes[0].incident_id == outcomes[1].incident_id
        assert sorted(outcome.created for outcome in outcomes) == [False, True]
    finally:
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_media_analyzed_handlers_complete_with_tiny_connection_pool(
    db_session: Session,
    test_database_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent media-analyzed handlers must not exhaust a tiny pool.

    The worker's lock connections and sessions are pointed at a dedicated
    engine with ``pool_size=2`` and ``pool_timeout=5``. With at least four
    concurrent handlers (same-item duplicates plus different items), the
    per-process semaphore serializes handlers so each needs only the lock
    connection plus one sequential session connection; without that bound
    the handlers between them need more connections than the pool has and
    time out waiting. The same-item aggregate is still charged once.
    """

    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    reserved = get_settings().llm_reserved_tokens_per_call
    client = _FakeLlmClient([GOOD, GOOD, GOOD, GOOD, GOOD])
    small_engine = create_engine(
        test_database_url,
        pool_pre_ping=True,
        pool_size=2,
        max_overflow=0,
        pool_timeout=5,
    )
    small_factory = sessionmaker(bind=small_engine, expire_on_commit=False)

    @contextmanager
    def small_session_scope() -> Iterator[Session]:
        session = small_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    monkeypatch.setattr(analysis_module, "get_engine", lambda: small_engine)
    monkeypatch.setattr(analysis_module, "session_scope", small_session_scope)
    try:
        _vip1, first_item = _setup(db_session, sink)
        _vip2, second_item = _setup(db_session, sink)
        _vip3, third_item = _setup(db_session, sink)
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        payloads = [
            _payload(first_item.id),
            _payload(first_item.id),
            _payload(second_item.id),
            _payload(third_item.id),
            _payload(first_item.id),
        ]
        started = time.monotonic()
        outcomes = await asyncio.wait_for(
            asyncio.gather(*(worker.handle_media_analyzed(payload) for payload in payloads)),
            timeout=30,
        )
        elapsed = time.monotonic() - started

        assert elapsed < 20
        assert len(outcomes) == 5
        assert client.calls == 3
        assert _budget_used(db_session) - budget_before == 3 * reserved
        assert outcomes[0].incident_id is not None
        assert outcomes[1].incident_id == outcomes[0].incident_id
        assert outcomes[4].incident_id == outcomes[0].incident_id
        assert outcomes[2].incident_id is not None
        assert outcomes[2].incident_id != outcomes[0].incident_id
        assert outcomes[3].incident_id is not None
        assert outcomes[3].incident_id != outcomes[0].incident_id
        assert outcomes[3].incident_id != outcomes[2].incident_id
    finally:
        _cleanup(db_session, sink, budget_before)
        small_engine.dispose()


@DB_REQUIRED
async def test_media_analyzed_cancelled_while_acquiring_releases_connection(
    db_session: Session, pg_engine: Engine
) -> None:
    """Cancelling a handler blocked in ``pg_advisory_lock`` releases its connection.

    The lock is held externally so the handler blocks acquiring it;
    cancelling must wait shielded for the acquire thread, release the
    connection it eventually acquires, and re-raise, leaving a later
    handler for the same item free to take the lock and complete.
    """

    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    client = _FakeLlmClient([GOOD])
    holder = pg_engine.connect()
    try:
        _vip, item = _setup(db_session, sink)
        lock_key = f"media-ocr:{item.id}"
        holder.execute(text("SELECT pg_advisory_lock(hashtext(:lock_key))"), {"lock_key": lock_key})
        holder.commit()
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(0.0),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        task = asyncio.create_task(worker.handle_media_analyzed(_payload(item.id)))
        await asyncio.sleep(0.5)
        task.cancel()
        await asyncio.sleep(0.3)
        holder.execute(text("SELECT pg_advisory_unlock(hashtext(:lock_key))"), {"lock_key": lock_key})
        holder.commit()
        with pytest.raises(asyncio.CancelledError):
            await task

        outcome = await asyncio.wait_for(worker.handle_media_analyzed(_payload(item.id)), timeout=10)
        assert outcome.created is True
        assert client.calls == 1
    finally:
        holder.close()
        _cleanup(db_session, sink, budget_before)


@DB_REQUIRED
async def test_text_handler_degraded_marks_only_text_rows(db_session: Session) -> None:
    sink: dict[str, Any] = {}
    budget_before = _budget_used(db_session)
    try:
        _vip, item = _setup(db_session, sink, caption=OCR_THREAT)
        db_session.add(
            Detection(
                scope=DetectionScope.ITEM,
                item_id=item.id,
                vip_id=None,
                detector="text_lexicon",
                model_version="2026.10.1",
                input_variant=InputVariant.OCR_TEXT,
                score=0.1,
                details={"threat_class": False},
            )
        )
        db_session.commit()
        worker = AnalysisWorker(toxicity_scorer=_FakeToxicityScorer(0.0))  # type: ignore[arg-type]
        outcome = await worker.handle({"item_id": str(item.id), "created": False, "rescore": False})

        assert outcome.degraded is True
        db_session.rollback()
        db_session.expire_all()
        rows = db_session.execute(select(Detection).where(Detection.item_id == item.id)).scalars().all()
        ocr_rows = [row for row in rows if row.input_variant == InputVariant.OCR_TEXT]
        text_rows = [row for row in rows if row.input_variant == InputVariant.TEXT]
        assert ocr_rows
        assert text_rows
        assert all((row.details or {}).get("degraded") is not True for row in ocr_rows)
        assert all((row.details or {}).get("degraded") is True for row in text_rows)
    finally:
        _cleanup(db_session, sink, budget_before)
