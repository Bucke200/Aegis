"""Analysis worker integration tests (Postgres)."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.models.collected import Account, Item, ItemVip
from aegis.common.models.enums import AliasKind, DetectionScope, InputVariant, Source
from aegis.common.models.incidents import Detection, Incident, IncidentVip
from aegis.common.models.ops import Outbox
from aegis.common.models.reference import VIP, VipAlias
from aegis.common.schemas import compute_dedup_key
from aegis.detectors.mentions import MentionResolver, resolve_for_item
from aegis.detectors.text import DetectionDraft
from aegis.pipeline.analysis import AnalysisWorker, VipConfigCache, finalize_analysis, prepare_analysis
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

THREAT_TEXT = "I will shoot asha example with a gun tomorrow"


class FakeToxicityScorer:
    model_version = "fake-toxicity"

    def __init__(self, score: float) -> None:
        self._score = score

    def score(self, text: str) -> float:
        return self._score


def _payload(text: str) -> dict[str, Any]:
    item = generate(
        SyntheticConfig(
            seed=71,
            campaign_accounts=1,
            impersonators=0,
            leaks=0,
            hinglish_threats=0,
            criticism=0,
        )
    )[0]
    payload = json.loads(item.model_dump_json())
    payload["content"]["text"] = text
    return payload


def _setup(db_session, text: str, *, followers: int = 0) -> tuple[VIP, Item]:
    vip = VIP(name="Vip Analysis")
    db_session.add(vip)
    db_session.flush()
    db_session.add(VipAlias(vip_id=vip.id, alias="asha example", kind=AliasKind.NAME, is_ambiguous=False))
    db_session.flush()

    normalized = Normalizer().normalize(db_session, _payload(text))
    item = db_session.get(Item, uuid.UUID(normalized.item_id))
    assert item is not None
    if item.account_id and followers:
        account = db_session.get(Account, item.account_id)
        assert account is not None
        account.followers = followers
        db_session.flush()
    resolve_for_item(db_session, item)
    db_session.flush()
    return vip, item


def _detection_count(db_session, item_id: uuid.UUID) -> int:
    return db_session.execute(
        select(func.count()).select_from(Detection).where(Detection.item_id == item_id)
    ).scalar_one()


@DB_REQUIRED
def test_prepare_resolves_mentions_and_persists_stage1(db_session) -> None:
    vip, item = _setup(db_session, THREAT_TEXT)
    context = prepare_analysis(db_session, {"item_id": str(item.id)})

    assert context is not None
    assert context.item_id == item.id
    assert context.links[0].vip_id == vip.id
    assert context.links[0].match_confidence == 1.0
    assert context.stage1_passes is True
    detectors = set(db_session.execute(select(Detection.detector).where(Detection.item_id == item.id)).scalars())
    assert detectors == {"text_lexicon"}


@DB_REQUIRED
def test_finalize_creates_incident_with_outbox(db_session) -> None:
    vip, item = _setup(db_session, THREAT_TEXT, followers=100_000)
    context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert context is not None

    outcome = finalize_analysis(
        db_session,
        context,
        stage2_detection=DetectionDraft(
            detector="text_intent_llm",
            model_version="fake:1",
            score=0.9,
            label="violent_threat",
            details={"specificity": {"time": "tomorrow"}},
        ),
    )
    assert outcome.created is True
    assert outcome.incident_id is not None
    assert outcome.severity == "critical"
    assert outcome.stage2 is True
    assert _detection_count(db_session, item.id) == 2

    incident = db_session.get(Incident, outcome.incident_id)
    assert incident is not None
    assert incident.item_id == item.id
    created = db_session.execute(
        select(func.count())
        .select_from(Outbox)
        .where(Outbox.event_type == "incident.created")
        .where(Outbox.payload["item_id"].astext == str(item.id))
    ).scalar_one()
    assert created == 1


@DB_REQUIRED
def test_degraded_finalize_marks_stage1_detections(db_session) -> None:
    _, item = _setup(db_session, THREAT_TEXT, followers=100_000)
    context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert context is not None

    outcome = finalize_analysis(db_session, context, degraded=True)
    assert outcome.degraded is True
    assert outcome.incident_id is not None
    details = db_session.execute(select(Detection.details).where(Detection.item_id == item.id)).scalars()
    assert all(row.get("degraded") is True for row in details)


@DB_REQUIRED
def test_criticism_only_is_clamped(db_session) -> None:
    _, item = _setup(db_session, "asha example's policies are disappointing", followers=1_000_000)
    context = prepare_analysis(
        db_session,
        {"item_id": str(item.id)},
        toxicity_scorer=FakeToxicityScorer(0.95),
    )
    assert context is not None

    outcome = finalize_analysis(db_session, context)
    assert outcome.risk_score == 0.54
    assert outcome.severity == "low"


@DB_REQUIRED
def test_unmentioned_item_is_skipped(db_session) -> None:
    _, item = _setup(db_session, "nobody here to worry about")
    assert prepare_analysis(db_session, {"item_id": str(item.id)}) is None
    assert _detection_count(db_session, item.id) == 0


@DB_REQUIRED
def test_prepare_persists_leak_pattern_below_stage1(db_session) -> None:
    _, item = _setup(db_session, "asha example call 9876543210 please")
    context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert context is not None
    assert context.stage1_passes is False

    rows = list(
        db_session.execute(
            select(Detection).where(Detection.item_id == item.id, Detection.detector == "leak_pattern")
        ).scalars()
    )
    assert len(rows) == 1
    row = rows[0]
    assert row.scope is DetectionScope.ITEM
    assert row.vip_id is None
    assert row.score == 0.85
    assert row.label == "mobile"
    serialized = json.dumps({"spans": row.spans, "details": row.details})
    assert "9876543210" not in serialized
    assert "+919876543210" not in serialized

    outcome = finalize_analysis(db_session, context)
    assert outcome.incident_id is not None
    incident = db_session.get(Incident, outcome.incident_id)
    assert incident is not None
    assert "leak" in incident.threat_types


@DB_REQUIRED
def test_prepare_skips_leak_on_unlinked_item(db_session) -> None:
    _, item = _setup(db_session, "call 9876543210 please")
    assert prepare_analysis(db_session, {"item_id": str(item.id)}) is None
    assert _detection_count(db_session, item.id) == 0


@DB_REQUIRED
def test_leak_pattern_scores_toward_every_linked_vip(db_session) -> None:
    vip, item = _setup(db_session, "asha example and bimal example call 9876543210 please")
    second = VIP(name="Vip Analysis Two")
    db_session.add(second)
    db_session.flush()
    db_session.add(VipAlias(vip_id=second.id, alias="bimal example", kind=AliasKind.NAME, is_ambiguous=False))
    db_session.flush()
    resolve_for_item(db_session, item)
    db_session.flush()

    context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert context is not None
    assert {link.vip_id for link in context.links} == {vip.id, second.id}
    rows = list(
        db_session.execute(
            select(Detection).where(Detection.item_id == item.id, Detection.detector == "leak_pattern")
        ).scalars()
    )
    assert len(rows) == 1
    assert rows[0].vip_id is None

    outcome = finalize_analysis(db_session, context)
    assert outcome.incident_id is not None
    linked = set(
        db_session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == outcome.incident_id)).scalars()
    )
    assert linked == {vip.id, second.id}


@DB_REQUIRED
def test_leak_pattern_runs_on_ocr_text(pg_engine) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import delete

    from aegis.common.models.collected import AccountVipScore
    from aegis.common.models.enums import DiscoveredVia, ItemType, MatchSource

    suffix = uuid.uuid4().hex[:8]
    account_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    vip_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip = VIP(name="OCR Leak VIP")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            account = Account(
                source=Source.X,
                platform_account_id=f"ocr-leak-{suffix}",
                handle="ocr_leak_user",
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                source=Source.X,
                platform_item_id=f"ocr-leak-{suffix}",
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                account_id=account.id,
                url="https://example.invalid/ocr-leak",
                text="lovely day at the park with friends",
                ocr_text="call 9876543210 now",
                collected_at=datetime(2026, 12, 12, tzinfo=UTC),
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(ItemVip(item_id=item.id, vip_id=vip.id, match_confidence=1.0, match_source=MatchSource.ALIAS))
            session.commit()

        worker = AnalysisWorker()
        asyncio.run(worker.handle_media_analyzed({"schema": 1, "item_id": str(item_id), "ocr_text": None}))
        with Session(pg_engine) as session:
            rows = list(
                session.execute(
                    select(Detection).where(Detection.item_id == item_id, Detection.detector == "leak_pattern")
                ).scalars()
            )
            assert len(rows) == 1
            assert rows[0].input_variant is InputVariant.OCR_TEXT
            assert rows[0].label == "mobile"
            serialized = json.dumps({"spans": rows[0].spans, "details": rows[0].details})
            assert "9876543210" not in serialized
            assert "+919876543210" not in serialized
    finally:
        with Session(pg_engine) as session:
            session.rollback()
            if item_id is not None:
                session.execute(
                    text("DELETE FROM outbox WHERE payload->>'item_id' = :item_id"),
                    {"item_id": str(item_id)},
                )
                session.execute(delete(Detection).where(Detection.item_id == item_id))
                session.execute(
                    delete(IncidentVip).where(
                        IncidentVip.incident_id.in_(select(Incident.id).where(Incident.item_id == item_id))
                    )
                )
                session.execute(delete(Incident).where(Incident.item_id == item_id))
                session.execute(delete(ItemVip).where(ItemVip.item_id == item_id))
                session.execute(delete(Item).where(Item.id == item_id))
            if account_id is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
                session.execute(delete(Account).where(Account.id == account_id))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            session.commit()


def _register_phone(session, vip_id: uuid.UUID, value: str):
    from aegis.api import schemas
    from aegis.api.services.fingerprints import FingerprintService
    from aegis.common.models.enums import FingerprintKind

    return FingerprintService(session).register(
        vip_id, schemas.FingerprintCreate(kind=FingerprintKind.PHONE, value=value)
    )


def _fingerprint_rows(db_session, item_id: uuid.UUID) -> list[Detection]:
    return list(
        db_session.execute(
            select(Detection).where(Detection.item_id == item_id, Detection.detector == "leak_fingerprint_match")
        ).scalars()
    )


def _assert_no_raw_phone(serialized: str) -> None:
    for raw in ("98765 43210", "9876543210", "+919876543210", "87654321"):
        assert raw not in serialized


@DB_REQUIRED
def test_fingerprint_match_linked_item_creates_critical_incident(db_session) -> None:
    vip, item = _setup(db_session, "asha example call 98765 43210 please")
    _register_phone(db_session, vip.id, "+91 9876543210")

    context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert context is not None
    assert context.stage1_passes is False

    rows = _fingerprint_rows(db_session, item.id)
    assert len(rows) == 1
    row = rows[0]
    assert row.scope is DetectionScope.ITEM
    assert row.vip_id == vip.id
    assert row.score == 1.0
    assert row.label == "mobile"
    assert row.input_variant is InputVariant.TEXT
    assert row.details["matched"][0]["vip_id"] == str(vip.id)
    assert row.details["matched"][0]["kind"] == "phone"
    _assert_no_raw_phone(json.dumps({"spans": row.spans, "details": row.details}))

    outcome = finalize_analysis(db_session, context)
    assert outcome.severity == "critical"
    assert outcome.risk_score == 1.0
    assert outcome.incident_id is not None
    incident = db_session.get(Incident, outcome.incident_id)
    assert incident is not None
    assert "leak" in incident.threat_types
    _assert_no_raw_phone(incident.explanation or "")
    linked = set(
        db_session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == outcome.incident_id)).scalars()
    )
    assert linked == {vip.id}


@DB_REQUIRED
def test_fingerprint_match_nonlinked_victim_gets_incident(db_session) -> None:
    vip, item = _setup(db_session, "asha example call 9876543210 please")
    victim = VIP(name="Vip Fingerprint Victim", monitoring_active=False)
    db_session.add(victim)
    db_session.flush()
    _register_phone(db_session, victim.id, "+91 98765-43210")

    context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert context is not None
    assert {link.vip_id for link in context.links} == {vip.id}

    rows = _fingerprint_rows(db_session, item.id)
    assert len(rows) == 1
    assert rows[0].vip_id == victim.id
    _assert_no_raw_phone(json.dumps({"spans": rows[0].spans, "details": rows[0].details}))

    outcome = finalize_analysis(db_session, context)
    assert outcome.severity == "critical"
    assert outcome.risk_score == 1.0
    assert outcome.incident_id is not None
    incident = db_session.get(Incident, outcome.incident_id)
    assert incident is not None
    _assert_no_raw_phone(incident.explanation or "")
    linked = set(
        db_session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == outcome.incident_id)).scalars()
    )
    assert victim.id in linked


@DB_REQUIRED
def test_fingerprint_match_redelivery_is_idempotent(db_session) -> None:
    vip, item = _setup(db_session, "asha example call 9876543210 please")
    _register_phone(db_session, vip.id, "+919876543210")

    first_context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert first_context is not None
    first = finalize_analysis(db_session, first_context)
    assert first.incident_id is not None

    second_context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert second_context is not None
    second = finalize_analysis(db_session, second_context)

    assert second.incident_id == first.incident_id
    assert len(_fingerprint_rows(db_session, item.id)) == 1
    incidents = list(db_session.execute(select(Incident).where(Incident.item_id == item.id)).scalars())
    assert len(incidents) == 1
    created = db_session.execute(
        select(func.count())
        .select_from(Outbox)
        .where(Outbox.event_type == "incident.created")
        .where(Outbox.payload["item_id"].astext == str(item.id))
    ).scalar_one()
    assert created == 1
    linked = list(
        db_session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == first.incident_id)).scalars()
    )
    assert linked == [vip.id]


@DB_REQUIRED
def test_fingerprint_match_detection_deleted_after_fingerprint_removal(db_session) -> None:
    from aegis.api.services.fingerprints import FingerprintService

    vip, item = _setup(db_session, "asha example call 9876543210 please")
    fingerprint = _register_phone(db_session, vip.id, "+919876543210")
    fingerprint_id = fingerprint.id

    first_context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert first_context is not None
    first = finalize_analysis(db_session, first_context)
    assert first.severity == "critical"
    assert first.risk_score == 1.0
    assert first.incident_id is not None
    rows = _fingerprint_rows(db_session, item.id)
    assert len(rows) == 1
    assert rows[0].vip_id == vip.id
    assert rows[0].spans[0]["category"] == "fingerprint_match"

    FingerprintService(db_session).remove(vip.id, fingerprint_id)
    db_session.flush()

    second_context = prepare_analysis(db_session, {"item_id": str(item.id)})
    assert second_context is not None
    assert _fingerprint_rows(db_session, item.id) == []

    second = finalize_analysis(db_session, second_context)
    assert second.incident_id == first.incident_id
    assert second.severity != "critical"
    assert second.risk_score < 1.0
    assert _fingerprint_rows(db_session, item.id) == []
    incident = db_session.get(Incident, first.incident_id)
    assert incident is not None


def _cleanup_fingerprint_rows(pg_engine, vip_id, item_id, account_id, user_id=None) -> None:
    from sqlalchemy import delete

    from aegis.common.models.collected import AccountVipScore

    with Session(pg_engine) as session:
        session.rollback()
        if item_id is not None:
            session.execute(
                text("DELETE FROM outbox WHERE payload->>'item_id' = :item_id"),
                {"item_id": str(item_id)},
            )
            session.execute(delete(Detection).where(Detection.item_id == item_id))
            session.execute(
                delete(IncidentVip).where(
                    IncidentVip.incident_id.in_(select(Incident.id).where(Incident.item_id == item_id))
                )
            )
            session.execute(delete(Incident).where(Incident.item_id == item_id))
            session.execute(delete(ItemVip).where(ItemVip.item_id == item_id))
            session.execute(delete(Item).where(Item.id == item_id))
        if account_id is not None:
            session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
            session.execute(delete(Account).where(Account.id == account_id))
        if vip_id is not None:
            session.execute(
                text("DELETE FROM outbox WHERE payload->>'vip_id' = :vip_id"),
                {"vip_id": str(vip_id)},
            )
            session.execute(text("DELETE FROM audit_log WHERE target = :vip_id"), {"vip_id": str(vip_id)})
            session.execute(delete(VIP).where(VIP.id == vip_id))
        if user_id is not None:
            session.execute(text("DELETE FROM users WHERE id = :user_id"), {"user_id": str(user_id)})
        session.commit()


@DB_REQUIRED
def test_fingerprint_match_ocr_variant_coexists_with_text(pg_engine) -> None:
    from datetime import UTC, datetime

    from aegis.common.models.enums import DiscoveredVia, ItemType, MatchSource

    suffix = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip = VIP(name="OCR Fingerprint VIP")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            _register_phone(session, vip.id, "+91 98765-43210")
            account = Account(
                source=Source.X,
                platform_account_id=f"ocr-fp-{suffix}",
                handle="ocr_fp_user",
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                source=Source.X,
                platform_item_id=f"ocr-fp-{suffix}",
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                account_id=account.id,
                url="https://example.invalid/ocr-fp",
                text="call 98765 43210 in text",
                ocr_text="call 98765 43210 in ocr",
                collected_at=datetime(2026, 12, 12, tzinfo=UTC),
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(ItemVip(item_id=item.id, vip_id=vip.id, match_confidence=1.0, match_source=MatchSource.ALIAS))
            session.commit()

        worker = AnalysisWorker()
        text_outcome = asyncio.run(worker.handle({"item_id": str(item_id)}))
        assert not text_outcome.skipped
        asyncio.run(worker.handle_media_analyzed({"schema": 1, "item_id": str(item_id), "ocr_text": None}))

        with Session(pg_engine) as session:
            rows = _fingerprint_rows(session, item_id)
            assert len(rows) == 2
            assert {row.input_variant for row in rows} == {InputVariant.TEXT, InputVariant.OCR_TEXT}
            assert all(row.vip_id == vip_id for row in rows)
            for row in rows:
                _assert_no_raw_phone(json.dumps({"spans": row.spans, "details": row.details}))
            incidents = list(session.execute(select(Incident).where(Incident.item_id == item_id)).scalars())
            assert len(incidents) == 1
            assert incidents[0].severity.value == "critical"
            _assert_no_raw_phone(incidents[0].explanation or "")
            linked = set(
                session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == incidents[0].id)).scalars()
            )
            assert linked == {vip_id}
    finally:
        _cleanup_fingerprint_rows(pg_engine, vip_id, item_id, account_id)


@DB_REQUIRED
def test_fingerprint_register_via_api_then_analyze(pg_engine) -> None:
    from collections.abc import Iterator

    from fastapi.testclient import TestClient

    from aegis.api.main import app
    from aegis.api.security import create_access_token
    from aegis.api.services.users import UserService
    from aegis.common.db import get_session
    from aegis.common.models.enums import UserRole

    suffix = uuid.uuid4().hex[:8]
    alias = f"victim{suffix} person"
    vip_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            admin = UserService(session).create_user(
                email=f"fp-admin-{suffix}@example.test",
                password="admin-pass",
                role=UserRole.ADMIN,
            )
            user_id = admin.id
            token = create_access_token(admin.id, admin.role.value)
            vip = VIP(name=f"Fingerprint API VIP {suffix}")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            session.add(VipAlias(vip_id=vip.id, alias=alias, kind=AliasKind.NAME, is_ambiguous=False))
            session.commit()

        def override_session() -> Iterator[Session]:
            override = Session(bind=pg_engine, expire_on_commit=False)
            try:
                yield override
                override.commit()
            except Exception:
                override.rollback()
                raise
            finally:
                override.close()

        app.dependency_overrides[get_session] = override_session
        try:
            with TestClient(app) as client:
                client.headers["Authorization"] = f"Bearer {token}"
                response = client.post(
                    f"/vips/{vip_id}/sensitive-fingerprints",
                    json={"kind": "phone", "value": "+91 98765-43210"},
                )
                assert response.status_code == 201
                _assert_no_raw_phone(response.text)
        finally:
            app.dependency_overrides.clear()

        with Session(pg_engine) as session:
            payload = _payload(f"{alias} call 98765 43210 please")
            platform_item_id = f"fp-api-{suffix}"
            payload["platform_item_id"] = platform_item_id
            payload["dedup_key"] = compute_dedup_key(Source.REPLAY, platform_item_id)
            normalized = Normalizer().normalize(session, payload)
            item = session.get(Item, uuid.UUID(normalized.item_id))
            assert item is not None
            item_id = item.id
            account_id = item.account_id
            resolve_for_item(session, item)
            session.commit()

        outcome = asyncio.run(AnalysisWorker().handle({"item_id": str(item_id)}))
        assert not outcome.skipped
        assert outcome.severity == "critical"
        assert outcome.risk_score == 1.0

        with Session(pg_engine) as session:
            rows = _fingerprint_rows(session, item_id)
            assert len(rows) == 1
            assert rows[0].vip_id == vip_id
            _assert_no_raw_phone(json.dumps({"spans": rows[0].spans, "details": rows[0].details}))
            incident = session.get(Incident, outcome.incident_id) if outcome.incident_id is not None else None
            assert incident is not None
            _assert_no_raw_phone(incident.explanation or "")
            linked = set(
                session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == incident.id)).scalars()
            )
            assert linked == {vip_id}
    finally:
        _cleanup_fingerprint_rows(pg_engine, vip_id, item_id, account_id, user_id=user_id)


def _make_item(db_session: Session, text: str, run_id: str, index: int) -> Item:
    payload = _payload(text)
    platform_item_id = f"analysis-cache-{run_id}-{index}"
    payload["platform_item_id"] = platform_item_id
    payload["dedup_key"] = compute_dedup_key(Source.REPLAY, platform_item_id)
    normalized = Normalizer().normalize(db_session, payload)
    item = db_session.get(Item, uuid.UUID(normalized.item_id))
    assert item is not None
    return item


def _setup_active_vip(db_session: Session, run_id: str) -> tuple[VIP, str]:
    alias = f"cachebuild{run_id}"
    vip = VIP(name=f"Cache VIP {run_id}")
    db_session.add(vip)
    db_session.flush()
    db_session.add(VipAlias(vip_id=vip.id, alias=alias, kind=AliasKind.NAME, is_ambiguous=False))
    db_session.flush()
    db_session.commit()
    return vip, alias


def _link_count(db_session: Session, item_id: uuid.UUID) -> int:
    db_session.expire_all()
    return int(
        db_session.execute(select(func.count()).select_from(ItemVip).where(ItemVip.item_id == item_id)).scalar_one()
    )


def _cleanup_committed(db_session: Session, vip_id: uuid.UUID | None, item_ids: list[uuid.UUID]) -> None:
    db_session.rollback()
    item_id_values = [str(item_id) for item_id in item_ids]
    if item_id_values:
        db_session.execute(
            text("DELETE FROM outbox WHERE payload->>'item_id' = ANY(:item_ids)"),
            {"item_ids": item_id_values},
        )
        db_session.execute(text("DELETE FROM items WHERE id::text = ANY(:item_ids)"), {"item_ids": item_id_values})
    if vip_id is not None:
        db_session.execute(
            text("DELETE FROM outbox WHERE payload->>'vip_id' = :vip_id"),
            {"vip_id": str(vip_id)},
        )
        db_session.execute(text("DELETE FROM vips WHERE id::text = :vip_id"), {"vip_id": str(vip_id)})
    db_session.commit()


@DB_REQUIRED
def test_analysis_worker_builds_automaton_once_across_items(db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    run_id = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    item_ids: list[uuid.UUID] = []
    try:
        vip, alias = _setup_active_vip(db_session, run_id)
        vip_id = vip.id
        items = [_make_item(db_session, f"hello {alias} world", run_id, index) for index in range(3)]
        item_ids = [item.id for item in items]
        db_session.commit()

        builds = 0

        class CountingResolver(MentionResolver):
            def __init__(self, configs) -> None:
                nonlocal builds
                builds += 1
                super().__init__(configs)

        monkeypatch.setattr("aegis.pipeline.analysis.MentionResolver", CountingResolver)
        worker = AnalysisWorker(vip_config_cache=VipConfigCache(ttl_seconds=3600.0))

        outcomes = [asyncio.run(worker.handle({"item_id": str(item.id)})) for item in items]

        assert builds == 1
        assert all(not outcome.skipped for outcome in outcomes)
        assert all(_link_count(db_session, item.id) >= 1 for item in items)
    finally:
        _cleanup_committed(db_session, vip_id, item_ids)


@DB_REQUIRED
def test_pause_stops_matches_after_invalidation(db_session) -> None:
    run_id = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    item_ids: list[uuid.UUID] = []
    try:
        vip, alias = _setup_active_vip(db_session, run_id)
        vip_id = vip.id
        cache = VipConfigCache(ttl_seconds=3600.0)
        worker = AnalysisWorker(vip_config_cache=cache)

        first = _make_item(db_session, f"hello {alias} world", run_id, 1)
        item_ids.append(first.id)
        db_session.commit()
        assert not asyncio.run(worker.handle({"item_id": str(first.id)})).skipped

        stored = db_session.get(VIP, vip.id)
        assert stored is not None
        stored.monitoring_active = False
        db_session.commit()

        second = _make_item(db_session, f"hello {alias} world", run_id, 2)
        item_ids.append(second.id)
        db_session.commit()
        assert not asyncio.run(worker.handle({"item_id": str(second.id)})).skipped

        cache.invalidate()

        third = _make_item(db_session, f"hello {alias} world", run_id, 3)
        item_ids.append(third.id)
        db_session.commit()
        outcome = asyncio.run(worker.handle({"item_id": str(third.id)}))
        assert outcome.skipped is True
        assert _link_count(db_session, third.id) == 0
    finally:
        _cleanup_committed(db_session, vip_id, item_ids)


@DB_REQUIRED
def test_pause_stops_matches_after_ttl_without_invalidation(db_session) -> None:
    run_id = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    item_ids: list[uuid.UUID] = []
    try:
        vip, alias = _setup_active_vip(db_session, run_id)
        vip_id = vip.id
        now = [1000.0]
        cache = VipConfigCache(ttl_seconds=60.0, clock=lambda: now[0])
        worker = AnalysisWorker(vip_config_cache=cache)

        first = _make_item(db_session, f"hello {alias} world", run_id, 1)
        item_ids.append(first.id)
        db_session.commit()
        assert not asyncio.run(worker.handle({"item_id": str(first.id)})).skipped

        stored = db_session.get(VIP, vip.id)
        assert stored is not None
        stored.monitoring_active = False
        db_session.commit()

        second = _make_item(db_session, f"hello {alias} world", run_id, 2)
        item_ids.append(second.id)
        db_session.commit()
        assert not asyncio.run(worker.handle({"item_id": str(second.id)})).skipped

        now[0] += 61.0

        third = _make_item(db_session, f"hello {alias} world", run_id, 3)
        item_ids.append(third.id)
        db_session.commit()
        outcome = asyncio.run(worker.handle({"item_id": str(third.id)}))
        assert outcome.skipped is True
        assert _link_count(db_session, third.id) == 0
    finally:
        _cleanup_committed(db_session, vip_id, item_ids)
