"""Media fork tests: normalizer payload and the analysis-worker fork matrix."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime
from io import BytesIO
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from PIL import Image
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.orm import Session

from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.config import Settings
from aegis.common.events import MediaAnalyzedEvent, MediaJob, MediaJobKind
from aegis.common.images import hash_image
from aegis.common.messaging import PermanentMessageError
from aegis.common.models.collected import Account, Item, ItemVip, Media
from aegis.common.models.enums import (
    DetectionScope,
    DiscoveredVia,
    InputVariant,
    ItemType,
    MatchSource,
    MediaType,
    ReferenceMediaKind,
    Source,
)
from aegis.common.models.incidents import Detection, Incident, IncidentEvent
from aegis.common.models.reference import VIP, ReferenceMedia
from aegis.common.safe_fetch import FetchResult
from aegis.common.storage import MissingObjectError, StoredObject, media_object_key, sha256_hex
from aegis.pipeline.analysis import AnalysisWorker, media_jobs_from_payload
from aegis.pipeline.media import MediaService
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def _media_payload(
    item_id: uuid.UUID,
    *,
    created: bool = True,
    source: Any = None,
    media: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "item_id": str(item_id),
        "created": created,
        "rescore": False,
        "media": media
        if media is not None
        else [
            {"url": "https://cdn.example.invalid/one.png", "type": "image", "platform_media_id": "m1"},
            {"url": "https://cdn.example.invalid/two.mp4", "type": "video", "platform_media_id": "m2"},
        ],
    }
    if source is not None:
        payload["source"] = source
    return payload


def test_media_jobs_from_created_payload() -> None:
    item_id = uuid.uuid4()
    jobs = media_jobs_from_payload(_media_payload(item_id))
    assert [(job.kind, job.item_id, job.url, job.media_type, job.platform_media_id) for job in jobs] == [
        (MediaJobKind.ITEM_MEDIA, item_id, "https://cdn.example.invalid/one.png", MediaType.IMAGE, "m1"),
        (MediaJobKind.ITEM_MEDIA, item_id, "https://cdn.example.invalid/two.mp4", MediaType.VIDEO, "m2"),
    ]


def test_media_jobs_from_rescore_and_no_media_payloads() -> None:
    item_id = uuid.uuid4()
    assert media_jobs_from_payload(_media_payload(item_id, created=False)) == []
    rescore = _media_payload(item_id, created=False)
    rescore["rescore"] = True
    assert media_jobs_from_payload(rescore) == []
    no_media = _media_payload(item_id)
    no_media["media"] = []
    assert media_jobs_from_payload(no_media) == []
    legacy = _media_payload(item_id)
    del legacy["created"]
    assert media_jobs_from_payload(legacy) == []


async def test_media_only_item_forks_before_no_link_skip() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    outcome = await worker.handle(_media_payload(uuid.uuid4()))
    assert outcome.skipped is True
    assert [job.platform_media_id for job in published] == ["m1", "m2"]


async def test_rescore_payload_forks_nothing_through_handle() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    payload = _media_payload(uuid.uuid4(), created=False)
    payload["rescore"] = True
    outcome = await worker.handle(payload)
    assert outcome.skipped is True
    assert published == []


def test_media_jobs_skip_telegram_tme_permalinks_only() -> None:
    item_id = uuid.uuid4()
    payload = _media_payload(
        item_id,
        source="telegram",
        media=[
            {"url": "https://t.me/somechannel/123", "type": "image", "platform_media_id": "tg1"},
            {"url": "https://www.t.me/somechannel/124", "type": "image", "platform_media_id": "tg2"},
            {"url": "https://cdn.example.invalid/direct.png", "type": "image", "platform_media_id": "cdn1"},
        ],
    )
    assert [job.platform_media_id for job in media_jobs_from_payload(payload)] == ["cdn1"]
    enum_payload = _media_payload(
        item_id,
        source=Source.TELEGRAM,
        media=[{"url": "https://t.me/somechannel/123", "type": "image", "platform_media_id": "tg1"}],
    )
    assert media_jobs_from_payload(enum_payload) == []


async def test_telegram_tme_media_forks_nothing_through_handle() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    payload = _media_payload(
        uuid.uuid4(),
        source="telegram",
        media=[{"url": "https://t.me/somechannel/123", "type": "image", "platform_media_id": "tg1"}],
    )
    outcome = await worker.handle(payload)
    assert outcome.skipped is True
    assert published == []


async def test_telegram_direct_cdn_media_forks_through_handle() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    payload = _media_payload(
        uuid.uuid4(),
        source="telegram",
        media=[{"url": "https://cdn.example.invalid/direct.png", "type": "image", "platform_media_id": "cdn1"}],
    )
    outcome = await worker.handle(payload)
    assert outcome.skipped is True
    assert [job.platform_media_id for job in published] == ["cdn1"]


async def test_non_telegram_tme_media_still_forks() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    payload = _media_payload(
        uuid.uuid4(),
        source="x",
        media=[{"url": "https://t.me/somechannel/123", "type": "image", "platform_media_id": "tg1"}],
    )
    outcome = await worker.handle(payload)
    assert outcome.skipped is True
    assert [job.platform_media_id for job in published] == ["tg1"]


async def test_fork_without_publisher_skips_media_validation() -> None:
    worker = AnalysisWorker()
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    payload = _media_payload(uuid.uuid4(), media=[{"type": "bogus"}])  # type: ignore[arg-type]
    outcome = await worker.handle(payload)
    assert outcome.skipped is True


def _collector_payload(text: str, media: list[dict[str, Any]]) -> dict[str, Any]:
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
    suffix = uuid.uuid4().hex[:12]
    payload["platform_item_id"] = f"fork-{suffix}"
    payload["dedup_key"] = None
    del payload["dedup_key"]
    payload["content"]["text"] = text
    payload["media"] = media
    payload["author"]["platform_account_id"] = f"fork-acct-{suffix}"
    return payload


@DB_REQUIRED
def test_normalizer_payload_carries_media_only_on_created(db_session: Session) -> None:
    created_item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        payload = _collector_payload(
            "photo with no words about anybody",
            [{"url": "https://cdn.example.invalid/one.png", "type": "image", "platform_media_id": "m1"}],
        )
        first = Normalizer().normalize(db_session, payload)
        created_item_id = uuid.UUID(first.item_id)
        account_id_uuid = db_session.execute(select(Item.account_id).where(Item.id == created_item_id)).scalar_one()
        account_id = account_id_uuid
        assert first.created is True
        assert first.to_payload()["media"] == [
            {"url": "https://cdn.example.invalid/one.png", "type": "image", "platform_media_id": "m1"}
        ]

        second = Normalizer().normalize(db_session, payload)
        assert second.created is False
        assert second.to_payload()["media"] == []
    finally:
        db_session.rollback()
        if created_item_id is not None:
            db_session.execute(delete(Item).where(Item.id == created_item_id))
        if account_id is not None:
            db_session.execute(delete(Account).where(Account.id == account_id))
        db_session.commit()


def _cleanup_committed(db_session: Session, *, vip_ids: list[uuid.UUID], item_ids: list[uuid.UUID]) -> None:
    db_session.rollback()
    if item_ids:
        values = [str(item_id) for item_id in item_ids]
        db_session.execute(
            text("DELETE FROM outbox WHERE payload->>'item_id' = ANY(:item_ids)"),
            {"item_ids": values},
        )
        db_session.execute(delete(Detection).where(Detection.item_id.in_(item_ids)))
        db_session.execute(delete(Media).where(Media.item_id.in_(item_ids)))
        db_session.execute(delete(Media).where(Media.first_seen_item_id.in_(item_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.item_id.in_(item_ids)))
        account_ids = list(
            db_session.execute(
                select(Item.account_id).where(Item.id.in_(item_ids)).where(Item.account_id.is_not(None))
            ).scalars()
        )
        db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
        if account_ids:
            db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
    if vip_ids:
        db_session.execute(delete(Detection).where(Detection.vip_id.in_(vip_ids)))
        db_session.execute(delete(ReferenceMedia).where(ReferenceMedia.vip_id.in_(vip_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.vip_id.in_(vip_ids)))
        db_session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
    db_session.commit()


def _add_linked_item_with_repurposed_detection(
    db_session: Session, *, vip_ids: list[uuid.UUID], item_ids: list[uuid.UUID]
) -> tuple[VIP, Item]:
    vip = VIP(name=f"Fork VIP {uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
    vip_ids.append(vip.id)
    suffix = uuid.uuid4().hex[:12]
    account = Account(
        source=Source.X,
        platform_account_id=f"fork-{suffix}",
        handle="fork_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    item = Item(
        source=Source.X,
        platform_item_id=f"fork-post-{suffix}",
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/fork",
        collected_at=datetime(2026, 1, 10, tzinfo=UTC),
        text="a photo with no VIP words",
        raw={"text": "fixture"},
    )
    db_session.add(item)
    db_session.flush()
    item_ids.append(item.id)
    db_session.add(
        ItemVip(
            item_id=item.id, vip_id=vip.id, match_confidence=0.6, match_source=MatchSource.MEDIA, matched_value="ref"
        )
    )
    db_session.add(
        Detection(
            scope=DetectionScope.ITEM,
            item_id=item.id,
            vip_id=None,
            detector="repurposed_media",
            model_version="matching-v1",
            input_variant=InputVariant.MEDIA,
            score=0.9,
            details={"earliest_item_id": str(uuid.uuid4())},
        )
    )
    db_session.commit()
    db_session.refresh(item)
    return vip, item


@DB_REQUIRED
async def test_media_analyzed_crosses_threshold_and_redelivery_is_one_incident(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    published_jobs: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published_jobs.append(job)

    try:
        _vip, item = _add_linked_item_with_repurposed_detection(db_session, vip_ids=vip_ids, item_ids=item_ids)
        worker = AnalysisWorker(publish_media_job=publish)
        payload = MediaAnalyzedEvent(item_id=item.id).model_dump(mode="json", by_alias=True)

        first = await worker.handle_media_analyzed(payload)
        assert first.created is True
        assert first.incident_id is not None
        assert first.risk_score >= 0.30
        assert first.skipped is False

        second = await worker.handle_media_analyzed(payload)
        assert second.created is False
        assert second.incident_id == first.incident_id
        assert published_jobs == []

        db_session.expire_all()
        incident_count = db_session.execute(
            select(func.count()).select_from(Incident).where(Incident.item_id == item.id)
        ).scalar_one()
        detection_count = db_session.execute(
            select(func.count())
            .select_from(Detection)
            .where(Detection.item_id == item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        link_count = db_session.execute(
            select(func.count()).select_from(ItemVip).where(ItemVip.item_id == item.id)
        ).scalar_one()
        assert incident_count == 1
        assert detection_count == 1
        assert link_count == 1
        rescore_events = db_session.execute(
            select(func.count())
            .select_from(IncidentEvent)
            .where(IncidentEvent.incident_id == first.incident_id)
            .where(IncidentEvent.reason == "media_analyzed")
        ).scalar_one()
        assert rescore_events == 1
    finally:
        _cleanup_committed(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
async def test_media_analyzed_missing_item_is_permanent(db_session: Session) -> None:
    worker = AnalysisWorker()
    payload = MediaAnalyzedEvent(item_id=uuid.uuid4()).model_dump(mode="json", by_alias=True)
    with pytest.raises(PermanentMessageError):
        await worker.handle_media_analyzed(payload)


def _gradient_bytes() -> bytes:
    image = Image.new("L", (64, 64))
    pixels = image.load()
    for x in range(64):
        for y in range(64):
            pixels[x, y] = (x * 4 + y * 2) % 256
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _cropped_bytes() -> bytes:
    image = Image.new("L", (64, 64))
    pixels = image.load()
    for x in range(64):
        for y in range(64):
            pixels[x, y] = (x * 4 + y * 2) % 256
    cropped = image.crop((8, 8, 56, 56)).resize((64, 64))
    buffer = BytesIO()
    cropped.save(buffer, format="PNG")
    return buffer.getvalue()


class _FakeFetcher:
    def __init__(self, body: bytes) -> None:
        self.body = body

    async def fetch(self, url: str, **kwargs: Any) -> FetchResult:
        return FetchResult(
            final_url=url,
            status=200,
            headers=httpx.Headers({"content-type": "image/png"}),
            body=self.body,
            content_type="image/png",
            redirects=0,
            peer_ip="203.0.113.10",
        )


class _FakeStorage:
    media_bucket = "aegis-media"

    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_bytes(self, bucket: str, object_key: str, data: bytes, **kwargs: Any) -> StoredObject:
        self.objects[(bucket, object_key)] = bytes(data)
        return StoredObject(bucket=bucket, object_key=object_key, sha256=sha256_hex(data), size=len(data))

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        stored = self.objects.get((bucket, object_key))
        if stored is None:
            raise MissingObjectError(f"object not found: {bucket}/{object_key}")
        return stored

    def stat_size(self, bucket: str, object_key: str) -> int:
        stored = self.objects.get((bucket, object_key))
        if stored is None:
            raise MissingObjectError(f"object not found: {bucket}/{object_key}")
        return len(stored)


class _CleanScanner:
    async def scan(self, data: bytes) -> Any:
        return SimpleNamespace(infected=False, virus_name=None)


class _ForkFakeEmbedder:
    def __init__(self) -> None:
        self.calls: list[bytes] = []

    def embed(self, data: bytes) -> list[float]:
        self.calls.append(data)
        return [1.0] + [0.0] * 511


class _ForkFakeOcrEngine:
    def __init__(self) -> None:
        self.calls: list[bytes] = []

    def recognize(self, data: bytes) -> str:
        self.calls.append(data)
        return ""


class _ForkFakeFrameExtractor:
    def __init__(self) -> None:
        self.calls: list[bytes] = []

    def extract(self, data: bytes) -> list[bytes]:
        self.calls.append(data)
        return []


@DB_REQUIRED
async def test_fork_worker_analyzed_incident_end_to_end(db_session: Session, pg_engine: Engine) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    forked: list[MediaJob] = []
    analyzed_events: list[MediaAnalyzedEvent] = []

    async def publish_job(job: MediaJob) -> None:
        forked.append(job)

    async def publish_analyzed(event: MediaAnalyzedEvent) -> None:
        analyzed_events.append(event)

    try:
        vip = VIP(name=f"Fork E2E VIP {uuid.uuid4().hex[:8]}")
        db_session.add(vip)
        db_session.flush()
        vip_ids.append(vip.id)
        base_bytes = _gradient_bytes()
        base_phash, base_dhash = hash_image(base_bytes)
        reference_key = f"reference/{vip.id}/{sha256_hex(base_bytes)}"
        db_session.add(
            ReferenceMedia(
                vip_id=vip.id,
                object_key=reference_key,
                kind=ReferenceMediaKind.PORTRAIT,
                phash=base_phash,
                dhash=base_dhash,
                embedding=[1.0] + [0.0] * 511,
            )
        )

        earlier_suffix = uuid.uuid4().hex[:12]
        earlier_account = Account(
            source=Source.REPLAY,
            platform_account_id=f"fork-earlier-{earlier_suffix}",
            handle="fork_earlier",
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        db_session.add(earlier_account)
        db_session.flush()
        earlier_item = Item(
            source=Source.REPLAY,
            platform_item_id=f"fork-earlier-post-{earlier_suffix}",
            dedup_key=uuid.uuid4().hex,
            item_type=ItemType.POST,
            account_id=earlier_account.id,
            url="https://example.invalid/post/fork-earlier",
            collected_at=datetime(2026, 8, 1, tzinfo=UTC),
            text="earlier photo post",
            raw={"text": "fixture"},
        )
        db_session.add(earlier_item)
        db_session.flush()
        item_ids.append(earlier_item.id)
        earlier_sha = sha256_hex(b"fork-earlier-media")
        db_session.add(
            Media(
                item_id=earlier_item.id,
                first_seen_item_id=earlier_item.id,
                content_sha256=earlier_sha,
                object_key=media_object_key(earlier_sha),
                type=MediaType.IMAGE,
                mime_type="image/png",
                size_bytes=10,
                phash="f" * 16,
                dhash="f" * 16,
                embedding=[1.0] + [0.0] * 511,
                first_seen_at=datetime(2026, 8, 1, tzinfo=UTC),
            )
        )
        db_session.commit()

        cropped = _cropped_bytes()
        collector_payload = _collector_payload(
            "a photo with no VIP words at all",
            [{"url": "https://cdn.example.invalid/cropped.png", "type": "image", "platform_media_id": "crop-1"}],
        )
        normalized = Normalizer().normalize(db_session, collector_payload)
        db_session.commit()
        item_id = uuid.UUID(normalized.item_id)
        item_ids.append(item_id)
        assert normalized.created is True
        assert normalized.to_payload()["media"] == [
            {"url": "https://cdn.example.invalid/cropped.png", "type": "image", "platform_media_id": "crop-1"}
        ]

        analysis_worker = AnalysisWorker(publish_media_job=publish_job)
        skipped = await analysis_worker.handle(normalized.to_payload())
        assert skipped.skipped is True
        assert len(forked) == 1
        job = forked[0]
        assert job.item_id == item_id
        assert job.media_type is MediaType.IMAGE

        ocr_engine = _ForkFakeOcrEngine()
        frame_extractor = _ForkFakeFrameExtractor()
        media_service = MediaService(
            fetcher=_FakeFetcher(cropped),  # type: ignore[arg-type]
            storage=_FakeStorage(),  # type: ignore[arg-type]
            scanner=_CleanScanner(),  # type: ignore[arg-type]
            settings=Settings(_env_file=None),
            session_factory=lambda: Session(pg_engine),
            embedder=_ForkFakeEmbedder(),
            ocr_engine=ocr_engine,
            frame_extractor=frame_extractor,
            publish_media_analyzed=publish_analyzed,
        )
        await media_service.handle(job.model_dump(mode="json", by_alias=True))
        await media_service.handle(job.model_dump(mode="json", by_alias=True))
        assert ocr_engine.calls == [cropped, cropped]
        assert frame_extractor.calls == []

        db_session.rollback()
        db_session.expire_all()
        link = db_session.execute(select(ItemVip).where(ItemVip.item_id == item_id)).scalar_one()
        assert link.vip_id == vip.id
        assert link.match_source is MatchSource.MEDIA
        assert link.match_confidence == pytest.approx(1.0)
        assert link.matched_value == reference_key
        detection_count = db_session.execute(
            select(func.count())
            .select_from(Detection)
            .where(Detection.item_id == item_id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        assert detection_count == 1
        media_row = db_session.execute(select(Media).where(Media.content_sha256 == sha256_hex(cropped))).scalar_one()
        expected_phash, _expected_dhash = hash_image(cropped)
        assert media_row.phash == expected_phash
        assert media_row.embedding is not None
        assert list(media_row.embedding)[:1] == pytest.approx([1.0])
        assert len(analyzed_events) == 2
        assert analyzed_events[0].vip_links[0].vip_id == vip.id
        assert analyzed_events[0].repurposed[0].earliest_item_id == earlier_item.id

        payload = analyzed_events[0].model_dump(mode="json", by_alias=True)
        first = await analysis_worker.handle_media_analyzed(payload)
        assert first.created is True
        assert first.risk_score >= 0.30
        second = await analysis_worker.handle_media_analyzed(payload)
        assert second.created is False
        assert second.incident_id == first.incident_id
        assert len(forked) == 1

        db_session.rollback()
        db_session.expire_all()
        assert (
            db_session.execute(
                select(func.count()).select_from(Incident).where(Incident.item_id == item_id)
            ).scalar_one()
            == 1
        )
        assert (
            db_session.execute(select(func.count()).select_from(ItemVip).where(ItemVip.item_id == item_id)).scalar_one()
            == 1
        )
        incident = db_session.execute(select(Incident).where(Incident.item_id == item_id)).scalar_one()
        assert "repurposed_media" in (incident.threat_types or [])
    finally:
        _cleanup_committed(db_session, vip_ids=vip_ids, item_ids=item_ids)
