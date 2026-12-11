"""Media OCR and video keyframe tests: DB cases with fake OCR/embedder/extractor."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import uuid
from datetime import UTC, datetime
from io import BytesIO
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from PIL import Image
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import MediaAnalyzedEvent, MediaJob, MediaJobKind
from aegis.common.images import hash_image
from aegis.common.models.collected import Account, Item, ItemVip, Media
from aegis.common.models.enums import (
    DiscoveredVia,
    InputVariant,
    ItemType,
    MatchSource,
    MediaType,
    ReferenceMediaKind,
    Source,
)
from aegis.common.models.incidents import Detection
from aegis.common.models.reference import VIP, ReferenceMedia
from aegis.common.safe_fetch import FetchResult
from aegis.common.storage import MissingObjectError, StoredObject, media_object_key, sha256_hex
from aegis.detectors.intent import IntentClassifier
from aegis.pipeline.analysis import AnalysisWorker
from aegis.pipeline.keyframes import FrameExtractionError
from aegis.pipeline.media import MediaService

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

MP4_BYTES = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42mp41fake-wp22"
MP4_BYTES_2 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42mp41fake-wp22-2"


def _png_bytes(seed: int) -> bytes:
    image = Image.new("L", (64, 64))
    pixels = image.load()
    for x in range(64):
        for y in range(64):
            pixels[x, y] = (x * 4 + y * 2 + seed * 13) % 256
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class _FakeFetcher:
    def __init__(self, bodies: dict[str, bytes]) -> None:
        self.bodies = bodies

    async def fetch(self, url: str, **kwargs: Any) -> FetchResult:
        return FetchResult(
            final_url=url,
            status=200,
            headers=httpx.Headers({"content-type": "application/octet-stream"}),
            body=self.bodies[url],
            content_type="application/octet-stream",
            redirects=0,
            peer_ip="203.0.113.10",
        )


class _FakeStorage:
    def __init__(self) -> None:
        self.media_bucket = "aegis-media"
        self.objects: dict[tuple[str, str], bytes] = {}
        self._lock = threading.Lock()
        self.failing_put_ocr = False
        self.failing_put_index = False
        self.failing_get_keys: set[str] = set()

    def put_bytes(self, bucket: str, object_key: str, data: bytes, **kwargs: Any) -> StoredObject:
        if self.failing_put_ocr and object_key.endswith(".ocr"):
            raise RuntimeError("storage write boom")
        if self.failing_put_index and object_key.endswith(".ocr-index.json"):
            raise RuntimeError("storage index write boom")
        with self._lock:
            self.objects[(bucket, object_key)] = bytes(data)
        return StoredObject(bucket=bucket, object_key=object_key, sha256=sha256_hex(data), size=len(data))

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        if object_key in self.failing_get_keys:
            raise RuntimeError("storage read boom")
        with self._lock:
            stored = self.objects.get((bucket, object_key))
        if stored is None:
            raise MissingObjectError(f"object not found: {bucket}/{object_key}")
        return stored

    def stat_size(self, bucket: str, object_key: str) -> int:
        with self._lock:
            return len(self.objects[(bucket, object_key)])


class _CleanScanner:
    async def scan(self, data: bytes) -> Any:
        return SimpleNamespace(infected=False, virus_name=None)


class _FakeEmbedder:
    def __init__(self, vectors: dict[str, list[float]] | None = None) -> None:
        self.vectors = vectors or {}
        self.calls: list[bytes] = []

    def embed(self, data: bytes) -> list[float]:
        self.calls.append(data)
        return list(self.vectors.get(sha256_hex(data), [1.0] + [0.0] * 511))


class _FakeOcrEngine:
    def __init__(self, texts: dict[str, str] | None = None) -> None:
        self.texts = texts or {}
        self.calls: list[bytes] = []

    def recognize(self, data: bytes) -> str:
        self.calls.append(data)
        sha = sha256_hex(data)
        return self.texts.get(sha, f"ocr-{sha[:8]}")


class _EmptyOcrEngine:
    def recognize(self, data: bytes) -> str:
        return ""


class _FailingOcrEngine:
    def recognize(self, data: bytes) -> str:
        raise RuntimeError("ocr boom")


class _FakeToxicityScorer:
    model_version = "fake-toxicity-ocr"

    def score(self, text: str) -> float:
        return 0.0


class _FakeLlmClient:
    model_version = "fake-llm-ocr"

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls = 0

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls += 1
        return self.responses.pop(0)


_GOOD_STAGE2: dict[str, Any] = {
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


class _FakeFrameExtractor:
    def __init__(self, frames: list[bytes] | None = None, *, error: Exception | None = None) -> None:
        self.frames = frames or []
        self.error = error
        self.calls: list[bytes] = []

    def extract(self, data: bytes) -> list[bytes]:
        self.calls.append(data)
        if self.error is not None:
            raise self.error
        return list(self.frames)


def _job_payload(item_id: uuid.UUID, url: str, media_type: MediaType) -> dict[str, Any]:
    return MediaJob(
        kind=MediaJobKind.ITEM_MEDIA,
        item_id=item_id,
        url=url,
        media_type=media_type,
        platform_media_id=f"wp22-{uuid.uuid4().hex[:8]}",
    ).model_dump(mode="json", by_alias=True)


def _create_item(db_session: Session, sink: dict[str, Any], text: str = "a photo with no words") -> Item:
    suffix = uuid.uuid4().hex[:12]
    account = Account(
        source=Source.X,
        platform_account_id=f"wp22-{suffix}",
        handle="wp22_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    item = Item(
        source=Source.X,
        platform_item_id=f"wp22-post-{suffix}",
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/wp22",
        collected_at=datetime(2026, 12, 1, tzinfo=UTC),
        text=text,
        raw={"text": "fixture"},
    )
    db_session.add(item)
    db_session.commit()
    db_session.refresh(item)
    sink.setdefault("item_ids", []).append(item.id)
    sink.setdefault("account_ids", []).append(account.id)
    return item


def _cleanup(db_session: Session, sink: dict[str, Any]) -> None:
    db_session.rollback()
    item_ids: list[uuid.UUID] = sink.get("item_ids", [])
    account_ids: list[uuid.UUID] = sink.get("account_ids", [])
    vip_ids: list[uuid.UUID] = sink.get("vip_ids", [])
    if item_ids:
        db_session.execute(delete(Detection).where(Detection.item_id.in_(item_ids)))
        db_session.execute(delete(Media).where(Media.item_id.in_(item_ids)))
        db_session.execute(delete(Media).where(Media.first_seen_item_id.in_(item_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.item_id.in_(item_ids)))
        db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
    if account_ids:
        db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
    if vip_ids:
        db_session.execute(delete(Detection).where(Detection.vip_id.in_(vip_ids)))
        db_session.execute(delete(ReferenceMedia).where(ReferenceMedia.vip_id.in_(vip_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.vip_id.in_(vip_ids)))
        db_session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
    db_session.commit()


def _service(
    pg_engine: Engine,
    *,
    bodies: dict[str, bytes],
    storage: _FakeStorage,
    embedder: _FakeEmbedder | None = None,
    ocr_engine: Any = None,
    frame_extractor: Any = None,
    settings: Settings | None = None,
    published: list[MediaAnalyzedEvent],
) -> MediaService:
    async def publish(event: MediaAnalyzedEvent) -> None:
        published.append(event)

    return MediaService(
        fetcher=_FakeFetcher(bodies),  # type: ignore[arg-type]
        storage=storage,  # type: ignore[arg-type]
        scanner=_CleanScanner(),  # type: ignore[arg-type]
        settings=settings or Settings(_env_file=None),
        session_factory=lambda: Session(pg_engine),
        embedder=embedder or _FakeEmbedder(),
        ocr_engine=ocr_engine if ocr_engine is not None else _EmptyOcrEngine(),
        frame_extractor=frame_extractor if frame_extractor is not None else _FakeFrameExtractor([]),
        publish_media_analyzed=publish,
    )


def _item_ocr_text(db_session: Session, item_id: uuid.UUID) -> str | None:
    db_session.rollback()
    db_session.expire_all()
    return db_session.execute(select(Item.ocr_text).where(Item.id == item_id)).scalar_one()


def _ocr_index(storage: _FakeStorage, item_id: uuid.UUID) -> list[str]:
    raw = storage.objects[(storage.media_bucket, f"media/item-{item_id}.ocr-index.json")]
    parsed = json.loads(raw.decode())
    assert isinstance(parsed, list)
    return [str(entry) for entry in parsed]


def _expected_aggregate(db_session: Session, item_id: uuid.UUID, storage: _FakeStorage) -> str:
    db_session.rollback()
    db_session.expire_all()
    rows = db_session.execute(
        select(Media.content_sha256).where(Media.item_id == item_id).order_by(Media.first_seen_at, Media.id)
    ).scalars()
    segments = []
    for sha in rows:
        raw = storage.objects.get((storage.media_bucket, f"media/{sha}.ocr"))
        if raw:
            segments.append(raw.decode())
    return "\n".join(segments)


@DB_REQUIRED
async def test_image_ocr_segment_aggregate_and_event(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        body = _png_bytes(1)
        text = "hello world\n\u0939\u0948\u0932\u094b"
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/a.png": body},
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(body): text}),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/a.png", MediaType.IMAGE))

        assert len(published) == 1
        assert published[0].ocr_text == text
        assert _item_ocr_text(db_session, item.id) == text
        assert storage.objects[(storage.media_bucket, f"media/{sha256_hex(body)}.ocr")].decode() == text
        db_session.rollback()
        db_session.expire_all()
        row = db_session.execute(select(Media).where(Media.content_sha256 == sha256_hex(body))).scalar_one()
        assert row.phash is not None
        assert row.mime_type == "image/png"
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_multi_image_aggregate_order_and_redelivery(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        first, second = _png_bytes(2), _png_bytes(3)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/1.png": first, "https://cdn.example.invalid/2.png": second},
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(first): "first image text", sha256_hex(second): "second image text"}),
            published=published,
        )
        job1 = _job_payload(item.id, "https://cdn.example.invalid/1.png", MediaType.IMAGE)
        job2 = _job_payload(item.id, "https://cdn.example.invalid/2.png", MediaType.IMAGE)
        await service.handle(job1)
        assert published[-1].ocr_text == "first image text"
        await service.handle(job2)

        expected = _expected_aggregate(db_session, item.id, storage)
        assert set(expected.split("\n")) == {"first image text", "second image text"}
        assert published[-1].ocr_text == expected
        assert _item_ocr_text(db_session, item.id) == expected

        await service.handle(job1)
        await service.handle(job2)
        assert _item_ocr_text(db_session, item.id) == expected
        assert published[-1].ocr_text == expected
        db_session.rollback()
        db_session.expire_all()
        count = db_session.execute(select(func.count()).select_from(Media).where(Media.item_id == item.id)).scalar_one()
        assert count == 2
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_ocr_failure_is_fail_open(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        body = _png_bytes(4)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/fail.png": body},
            storage=storage,
            ocr_engine=_FailingOcrEngine(),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/fail.png", MediaType.IMAGE))

        assert len(published) == 1
        assert published[0].ocr_text is None
        assert _item_ocr_text(db_session, item.id) is None
        assert (storage.media_bucket, f"media/{sha256_hex(body)}.ocr") not in storage.objects
        db_session.rollback()
        db_session.expire_all()
        row = db_session.execute(select(Media).where(Media.content_sha256 == sha256_hex(body))).scalar_one()
        assert row.phash is not None
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_ocr_disabled_skips_engine(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        body = _png_bytes(5)
        storage = _FakeStorage()
        ocr = _FakeOcrEngine({sha256_hex(body): "never seen"})
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/off.png": body},
            storage=storage,
            ocr_engine=ocr,
            settings=Settings(_env_file=None, media_ocr_enabled=False),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/off.png", MediaType.IMAGE))

        assert ocr.calls == []
        assert len(published) == 1
        assert published[0].ocr_text is None
        assert _item_ocr_text(db_session, item.id) is None
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_concurrent_jobs_converge_to_sequential_aggregate(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        first, second = _png_bytes(6), _png_bytes(7)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/c1.png": first, "https://cdn.example.invalid/c2.png": second},
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(first): "concurrent one", sha256_hex(second): "concurrent two"}),
            published=published,
        )
        job1 = _job_payload(item.id, "https://cdn.example.invalid/c1.png", MediaType.IMAGE)
        job2 = _job_payload(item.id, "https://cdn.example.invalid/c2.png", MediaType.IMAGE)
        await asyncio.gather(service.handle(job1), service.handle(job2))

        expected = _expected_aggregate(db_session, item.id, storage)
        assert set(expected.split("\n")) == {"concurrent one", "concurrent two"}
        aggregate = _item_ocr_text(db_session, item.id)
        assert aggregate is not None
        assert set(aggregate.split("\n")) == {"concurrent one", "concurrent two"}
        assert len(aggregate.split("\n")) == 2
        assert len(published) == 2
        assert all(event.ocr_text for event in published)
        assert any(
            event.ocr_text is not None and set(event.ocr_text.split("\n")) == {"concurrent one", "concurrent two"}
            for event in published
        )
        assert set(_ocr_index(storage, item.id)) == {sha256_hex(first), sha256_hex(second)}
        assert len(_ocr_index(storage, item.id)) == 2

        await service.handle(job1)
        await service.handle(job2)
        redelivered = _item_ocr_text(db_session, item.id)
        assert redelivered is not None
        assert set(redelivered.split("\n")) == {"concurrent one", "concurrent two"}
        assert len(redelivered.split("\n")) == 2
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_video_frames_match_ocr_and_event(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {"vip_ids": []}
    published: list[MediaAnalyzedEvent] = []
    try:
        vip = VIP(name=f"WP22 VIP {uuid.uuid4().hex[:8]}")
        db_session.add(vip)
        db_session.flush()
        sink["vip_ids"].append(vip.id)
        frame0, frame1 = _png_bytes(10), _png_bytes(11)
        ref_phash, ref_dhash = hash_image(frame0)
        reference_key = f"reference/{vip.id}/{sha256_hex(frame0)}"
        db_session.add(
            ReferenceMedia(
                vip_id=vip.id,
                object_key=reference_key,
                kind=ReferenceMediaKind.PORTRAIT,
                phash=ref_phash,
                dhash=ref_dhash,
                embedding=[1.0] + [0.0] * 511,
            )
        )
        earlier_item = _create_item(db_session, sink, text="earlier photo post")
        earlier_sha = sha256_hex(b"wp22-earlier-media")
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

        item = _create_item(db_session, sink)
        storage = _FakeStorage()
        embedder = _FakeEmbedder({sha256_hex(frame1): [0.0, 1.0] + [0.0] * 510})
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/clip.mp4": MP4_BYTES},
            storage=storage,
            embedder=embedder,
            ocr_engine=_FakeOcrEngine({sha256_hex(frame0): "frame zero text", sha256_hex(frame1): "frame one text"}),
            frame_extractor=_FakeFrameExtractor([frame0, frame1]),
            published=published,
        )
        job = _job_payload(item.id, "https://cdn.example.invalid/clip.mp4", MediaType.VIDEO)
        await service.handle(job)

        assert len(published) == 1
        assert published[0].ocr_text == "frame zero text\nframe one text"
        assert published[0].vip_links
        assert published[0].vip_links[0].vip_id == vip.id
        assert _item_ocr_text(db_session, item.id) == "frame zero text\nframe one text"
        video_sha = sha256_hex(MP4_BYTES)
        assert storage.objects[(storage.media_bucket, f"media/{video_sha}.ocr")].decode() == (
            "frame zero text\nframe one text"
        )

        db_session.rollback()
        db_session.expire_all()
        link = db_session.execute(select(ItemVip).where(ItemVip.item_id == item.id)).scalar_one()
        assert link.vip_id == vip.id
        assert link.match_source is MatchSource.MEDIA
        detection = db_session.execute(
            select(Detection).where(Detection.item_id == item.id, Detection.detector == "repurposed_media")
        ).scalar_one()
        video_row = db_session.execute(select(Media).where(Media.content_sha256 == video_sha)).scalar_one()
        assert detection.details["source_media_id"] == str(video_row.id)
        assert detection.details["media_id"] == str(video_row.id)
        assert detection.details["frame_index"] == 0
        assert video_row.phash is None
        assert video_row.dhash is None
        assert video_row.embedding is None
        frame_rows = db_session.execute(
            select(func.count()).select_from(Media).where(Media.item_id == item.id)
        ).scalar_one()
        assert frame_rows == 1

        await service.handle(job)
        db_session.rollback()
        db_session.expire_all()
        assert (
            db_session.execute(
                select(func.count()).select_from(Detection).where(Detection.item_id == item.id)
            ).scalar_one()
            == 1
        )
        assert (
            db_session.execute(select(func.count()).select_from(ItemVip).where(ItemVip.item_id == item.id)).scalar_one()
            == 1
        )
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_video_keyframe_cap_enforced(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        frames = [_png_bytes(100 + i) for i in range(35)]
        storage = _FakeStorage()
        embedder = _FakeEmbedder()
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/long.mp4": MP4_BYTES_2},
            storage=storage,
            embedder=embedder,
            ocr_engine=_FakeOcrEngine(),
            frame_extractor=_FakeFrameExtractor(frames),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/long.mp4", MediaType.VIDEO))

        assert len(embedder.calls) == 30
        assert len(published) == 1
        aggregate = _item_ocr_text(db_session, item.id)
        assert aggregate is not None
        assert len(aggregate.split("\n")) == 30
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_video_extractor_failure_and_empty_publish_nothing(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        storage = _FakeStorage()
        failing = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/bad.mp4": MP4_BYTES},
            storage=storage,
            ocr_engine=_FakeOcrEngine(),
            frame_extractor=_FakeFrameExtractor(error=FrameExtractionError("ffmpeg failed with exit code 1")),
            published=published,
        )
        await failing.handle(_job_payload(item.id, "https://cdn.example.invalid/bad.mp4", MediaType.VIDEO))
        assert published == []
        assert _item_ocr_text(db_session, item.id) is None
        assert (storage.media_bucket, f"media/{sha256_hex(MP4_BYTES)}.ocr") not in storage.objects

        empty = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/empty.mp4": MP4_BYTES_2},
            storage=storage,
            ocr_engine=_FakeOcrEngine(),
            frame_extractor=_FakeFrameExtractor([]),
            published=published,
        )
        await empty.handle(_job_payload(item.id, "https://cdn.example.invalid/empty.mp4", MediaType.VIDEO))
        assert published == []
        db_session.rollback()
        db_session.expire_all()
        rows = db_session.execute(select(Media).where(Media.item_id == item.id)).scalars().all()
        assert len(rows) == 2
        assert all(row.phash is None for row in rows)
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_ocr_segment_write_failure_propagates_without_aggregate_update(
    db_session: Session, pg_engine: Engine
) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        body = _png_bytes(20)
        storage = _FakeStorage()
        storage.failing_put_ocr = True
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/writefail.png": body},
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(body): "segment text"}),
            published=published,
        )
        with pytest.raises(RuntimeError, match="storage write boom"):
            await service.handle(_job_payload(item.id, "https://cdn.example.invalid/writefail.png", MediaType.IMAGE))

        assert published == []
        assert _item_ocr_text(db_session, item.id) is None
        assert (storage.media_bucket, f"media/{sha256_hex(body)}.ocr") not in storage.objects
        db_session.rollback()
        db_session.expire_all()
        row = db_session.execute(select(Media).where(Media.content_sha256 == sha256_hex(body))).scalar_one()
        assert row.phash is None
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_ocr_segment_read_failure_preserves_existing_aggregate(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        first, second = _png_bytes(21), _png_bytes(22)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={
                "https://cdn.example.invalid/read1.png": first,
                "https://cdn.example.invalid/read2.png": second,
            },
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(first): "first segment", sha256_hex(second): "second segment"}),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/read1.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "first segment"

        storage.failing_get_keys.add(f"media/{sha256_hex(first)}.ocr")
        with pytest.raises(RuntimeError, match="storage read boom"):
            await service.handle(_job_payload(item.id, "https://cdn.example.invalid/read2.png", MediaType.IMAGE))

        assert len(published) == 1
        assert _item_ocr_text(db_session, item.id) == "first segment"
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_reposted_image_ocr_contributes_to_repost_item(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {"vip_ids": []}
    published: list[MediaAnalyzedEvent] = []
    text = "I will shoot asha example with a gun tomorrow"
    try:
        vip = VIP(name=f"Asha Example {uuid.uuid4().hex[:8]}")
        db_session.add(vip)
        db_session.flush()
        sink["vip_ids"].append(vip.id)
        first_item = _create_item(db_session, sink)
        repost_item = _create_item(db_session, sink)
        db_session.add(
            ItemVip(
                item_id=repost_item.id,
                vip_id=vip.id,
                match_confidence=1.0,
                match_source=MatchSource.ALIAS,
                matched_value="asha example",
            )
        )
        db_session.commit()

        body = _png_bytes(23)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={"https://cdn.example.invalid/shared.png": body},
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(body): text}),
            published=published,
        )
        await service.handle(_job_payload(first_item.id, "https://cdn.example.invalid/shared.png", MediaType.IMAGE))
        assert published[-1].ocr_text == text
        assert _item_ocr_text(db_session, first_item.id) == text

        await service.handle(_job_payload(repost_item.id, "https://cdn.example.invalid/shared.png", MediaType.IMAGE))
        assert published[-1].item_id == repost_item.id
        assert published[-1].ocr_text == text
        assert _item_ocr_text(db_session, repost_item.id) == text
        db_session.rollback()
        db_session.expire_all()
        rows = db_session.execute(select(Media).where(Media.content_sha256 == sha256_hex(body))).scalars().all()
        assert len(rows) == 1
        assert rows[0].item_id == first_item.id
        repost_rows = db_session.execute(
            select(func.count()).select_from(Media).where(Media.item_id == repost_item.id)
        ).scalar_one()
        assert repost_rows == 0

        await service.handle(_job_payload(repost_item.id, "https://cdn.example.invalid/shared.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, repost_item.id) == text
        await service.handle(_job_payload(first_item.id, "https://cdn.example.invalid/shared.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, first_item.id) == text

        client = _FakeLlmClient([_GOOD_STAGE2])
        worker = AnalysisWorker(
            toxicity_scorer=_FakeToxicityScorer(),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        outcome = await worker.handle_media_analyzed(published[1].model_dump(mode="json", by_alias=True))
        assert outcome.created is True
        assert client.calls == 1
        db_session.rollback()
        db_session.expire_all()
        detectors = set(
            db_session.execute(
                select(Detection.detector).where(
                    Detection.item_id == repost_item.id,
                    Detection.input_variant == InputVariant.OCR_TEXT,
                )
            ).scalars()
        )
        assert "text_lexicon" in detectors
        assert "text_intent_llm" in detectors

        second_body = _png_bytes(24)
        second_text = "second shared segment text"
        service_with_second = _service(
            pg_engine,
            bodies={
                "https://cdn.example.invalid/shared.png": body,
                "https://cdn.example.invalid/shared2.png": second_body,
            },
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(body): text, sha256_hex(second_body): second_text}),
            published=published,
        )
        await service_with_second.handle(
            _job_payload(first_item.id, "https://cdn.example.invalid/shared2.png", MediaType.IMAGE)
        )
        await service_with_second.handle(
            _job_payload(repost_item.id, "https://cdn.example.invalid/shared2.png", MediaType.IMAGE)
        )
        repost_aggregate = _item_ocr_text(db_session, repost_item.id)
        assert repost_aggregate is not None
        assert set(repost_aggregate.split("\n")) == {text, second_text}
        assert len(repost_aggregate.split("\n")) == 2
        assert published[-1].ocr_text == repost_aggregate
        assert _ocr_index(storage, repost_item.id) == [sha256_hex(body), sha256_hex(second_body)]

        await service_with_second.handle(
            _job_payload(repost_item.id, "https://cdn.example.invalid/shared.png", MediaType.IMAGE)
        )
        after_redelivery = _item_ocr_text(db_session, repost_item.id)
        assert after_redelivery is not None
        assert set(after_redelivery.split("\n")) == {text, second_text}
        assert len(after_redelivery.split("\n")) == 2
        assert _ocr_index(storage, repost_item.id) == [sha256_hex(body), sha256_hex(second_body)]

        await service_with_second.handle(
            _job_payload(first_item.id, "https://cdn.example.invalid/shared.png", MediaType.IMAGE)
        )
        first_aggregate = _item_ocr_text(db_session, first_item.id)
        assert first_aggregate is not None
        assert set(first_aggregate.split("\n")) == {text, second_text}
        assert len(first_aggregate.split("\n")) == 2
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_repost_aggregate_unions_segments_in_append_order(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        bodies = {
            "https://cdn.example.invalid/alpha.png": _png_bytes(31),
            "https://cdn.example.invalid/bravo.png": _png_bytes(32),
            "https://cdn.example.invalid/charlie.png": _png_bytes(33),
            "https://cdn.example.invalid/delta.png": _png_bytes(34),
        }
        texts = {
            sha256_hex(bodies["https://cdn.example.invalid/alpha.png"]): "alpha segment",
            sha256_hex(bodies["https://cdn.example.invalid/bravo.png"]): "bravo segment",
            sha256_hex(bodies["https://cdn.example.invalid/charlie.png"]): "charlie segment",
            sha256_hex(bodies["https://cdn.example.invalid/delta.png"]): "delta segment",
        }
        urls = {
            "https://cdn.example.invalid/alpha.png": "alpha",
            "https://cdn.example.invalid/bravo.png": "bravo",
            "https://cdn.example.invalid/charlie.png": "charlie",
            "https://cdn.example.invalid/delta.png": "delta",
        }
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies=bodies,
            storage=storage,
            ocr_engine=_FakeOcrEngine(texts),
            published=published,
        )

        def sha_for(name: str) -> str:
            url = next(key for key, value in urls.items() if value == name)
            return sha256_hex(bodies[url])

        def url_for(name: str) -> str:
            return next(key for key, value in urls.items() if value == name)

        for name in ("alpha", "bravo", "charlie"):
            owner = _create_item(db_session, sink)
            await service.handle(_job_payload(owner.id, url_for(name), MediaType.IMAGE))

        for order in (("alpha", "bravo", "charlie"), ("charlie", "alpha", "bravo"), ("bravo", "charlie", "alpha")):
            target = _create_item(db_session, sink)
            for name in order:
                await service.handle(_job_payload(target.id, url_for(name), MediaType.IMAGE))
                aggregate = _item_ocr_text(db_session, target.id)
                assert aggregate is not None
                seen_names = order[: order.index(name) + 1]
                assert set(aggregate.split("\n")) == {texts[sha_for(seen)] for seen in seen_names}
                assert len(aggregate.split("\n")) == len(seen_names)
                assert published[-1].ocr_text == aggregate
            assert _ocr_index(storage, target.id) == [sha_for(name) for name in order]

            for name in (order[0], order[-1]):
                await service.handle(_job_payload(target.id, url_for(name), MediaType.IMAGE))
                aggregate = _item_ocr_text(db_session, target.id)
                assert aggregate is not None
                assert set(aggregate.split("\n")) == {texts[sha_for(seen)] for seen in order}
                assert len(aggregate.split("\n")) == 3
                assert _ocr_index(storage, target.id) == [sha_for(name) for name in order]

        mixed = _create_item(db_session, sink)
        await service.handle(_job_payload(mixed.id, url_for("delta"), MediaType.IMAGE))
        await service.handle(_job_payload(mixed.id, url_for("alpha"), MediaType.IMAGE))
        await service.handle(_job_payload(mixed.id, url_for("bravo"), MediaType.IMAGE))
        await service.handle(_job_payload(mixed.id, url_for("delta"), MediaType.IMAGE))
        aggregate = _item_ocr_text(db_session, mixed.id)
        assert aggregate is not None
        assert set(aggregate.split("\n")) == {"alpha segment", "bravo segment", "delta segment"}
        assert len(aggregate.split("\n")) == 3
        assert _ocr_index(storage, mixed.id) == [sha_for("delta"), sha_for("alpha"), sha_for("bravo")]
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_ocr_index_write_failure_rolls_back_aggregate(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        first, second = _png_bytes(41), _png_bytes(42)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={
                "https://cdn.example.invalid/index1.png": first,
                "https://cdn.example.invalid/index2.png": second,
            },
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha256_hex(first): "index first", sha256_hex(second): "index second"}),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/index1.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "index first"

        storage.failing_put_index = True
        with pytest.raises(RuntimeError, match="storage index write boom"):
            await service.handle(_job_payload(item.id, "https://cdn.example.invalid/index2.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "index first"
        assert len(published) == 1

        storage.failing_put_index = False
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/index2.png", MediaType.IMAGE))
        aggregate = _item_ocr_text(db_session, item.id)
        assert aggregate is not None
        assert set(aggregate.split("\n")) == {"index first", "index second"}
        assert _ocr_index(storage, item.id) == [sha256_hex(first), sha256_hex(second)]
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_late_own_segment_reconciled_on_every_rebuild(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        body_a, body_b, body_c = _png_bytes(51), _png_bytes(52), _png_bytes(53)
        body_a2, body_b2 = _png_bytes(54), _png_bytes(55)
        sha_a, sha_b, sha_c = sha256_hex(body_a), sha256_hex(body_b), sha256_hex(body_c)
        sha_a2, sha_b2 = sha256_hex(body_a2), sha256_hex(body_b2)
        bodies = {
            "https://cdn.example.invalid/late-a.png": body_a,
            "https://cdn.example.invalid/late-b.png": body_b,
            "https://cdn.example.invalid/late-c.png": body_c,
            "https://cdn.example.invalid/late-a2.png": body_a2,
            "https://cdn.example.invalid/late-b2.png": body_b2,
        }
        texts = {
            sha_a: "late alpha",
            sha_b: "late bravo",
            sha_c: "late charlie",
            sha_a2: "late alpha2",
            sha_b2: "late bravo2",
        }
        storage = _FakeStorage()
        failing_service = _service(
            pg_engine, bodies=bodies, storage=storage, ocr_engine=_FailingOcrEngine(), published=published
        )
        ok_service = _service(
            pg_engine, bodies=bodies, storage=storage, ocr_engine=_FakeOcrEngine(texts), published=published
        )

        item = _create_item(db_session, sink)
        await failing_service.handle(_job_payload(item.id, "https://cdn.example.invalid/late-a.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) is None
        assert (storage.media_bucket, f"media/{sha_a}.ocr") not in storage.objects
        await ok_service.handle(_job_payload(item.id, "https://cdn.example.invalid/late-b.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "late bravo"
        assert _ocr_index(storage, item.id) == [sha_b]

        storage.put_bytes(storage.media_bucket, f"media/{sha_a}.ocr", b"late alpha")
        await ok_service.handle(_job_payload(item.id, "https://cdn.example.invalid/late-c.png", MediaType.IMAGE))
        aggregate = _item_ocr_text(db_session, item.id)
        assert aggregate == "late alpha\nlate bravo\nlate charlie"
        assert published[-1].ocr_text == aggregate
        assert _ocr_index(storage, item.id) == [sha_a, sha_b, sha_c]

        redelivered_item = _create_item(db_session, sink)
        await failing_service.handle(
            _job_payload(redelivered_item.id, "https://cdn.example.invalid/late-a2.png", MediaType.IMAGE)
        )
        await ok_service.handle(
            _job_payload(redelivered_item.id, "https://cdn.example.invalid/late-b2.png", MediaType.IMAGE)
        )
        assert _item_ocr_text(db_session, redelivered_item.id) == "late bravo2"
        assert (storage.media_bucket, f"media/{sha_a2}.ocr") not in storage.objects
        storage.put_bytes(storage.media_bucket, f"media/{sha_a2}.ocr", b"late alpha2")
        await ok_service.handle(
            _job_payload(redelivered_item.id, "https://cdn.example.invalid/late-a2.png", MediaType.IMAGE)
        )
        assert _item_ocr_text(db_session, redelivered_item.id) == "late alpha2\nlate bravo2"
        assert _ocr_index(storage, redelivered_item.id) == [sha_a2, sha_b2]
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_repost_job_rebuilds_owner_item_aggregate(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        owner = _create_item(db_session, sink)
        repost = _create_item(db_session, sink)
        body = _png_bytes(61)
        sha = sha256_hex(body)
        text = "anchor shared segment"
        bodies = {"https://cdn.example.invalid/anchor.png": body}
        storage = _FakeStorage()
        failing_service = _service(
            pg_engine, bodies=bodies, storage=storage, ocr_engine=_FailingOcrEngine(), published=published
        )
        ok_service = _service(
            pg_engine,
            bodies=bodies,
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha: text}),
            published=published,
        )
        await failing_service.handle(_job_payload(owner.id, "https://cdn.example.invalid/anchor.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, owner.id) is None

        await ok_service.handle(_job_payload(repost.id, "https://cdn.example.invalid/anchor.png", MediaType.IMAGE))
        assert published[-1].item_id == repost.id
        assert published[-1].ocr_text == text
        assert _item_ocr_text(db_session, repost.id) == text
        assert _item_ocr_text(db_session, owner.id) == text
        assert _ocr_index(storage, owner.id) == [sha]
        assert _ocr_index(storage, repost.id) == [sha]
        assert [event.item_id for event in published].count(owner.id) == 1

        db_session.rollback()
        db_session.expire_all()
        rows = db_session.execute(select(Media).where(Media.content_sha256 == sha)).scalars().all()
        assert len(rows) == 1
        assert rows[0].item_id == owner.id
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_corrupt_ocr_index_reseeds_instead_of_failing(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        first, second = _png_bytes(71), _png_bytes(72)
        sha_first, sha_second = sha256_hex(first), sha256_hex(second)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={
                "https://cdn.example.invalid/corrupt1.png": first,
                "https://cdn.example.invalid/corrupt2.png": second,
            },
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha_first: "corrupt first", sha_second: "corrupt second"}),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/corrupt1.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "corrupt first"

        index_key = f"media/item-{item.id}.ocr-index.json"
        storage.put_bytes(storage.media_bucket, index_key, b"\xff\xfe{not json")
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/corrupt2.png", MediaType.IMAGE))
        aggregate = _item_ocr_text(db_session, item.id)
        assert aggregate == "corrupt first\ncorrupt second"
        assert published[-1].ocr_text == aggregate
        assert _ocr_index(storage, item.id) == [sha_first, sha_second]

        storage.put_bytes(storage.media_bucket, index_key, b'{"not": "a list"}')
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/corrupt1.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "corrupt first\ncorrupt second"
        assert _ocr_index(storage, item.id) == [sha_first, sha_second]
    finally:
        _cleanup(db_session, sink)


@DB_REQUIRED
async def test_missing_index_segment_dropped_from_rewritten_index(db_session: Session, pg_engine: Engine) -> None:
    sink: dict[str, Any] = {}
    published: list[MediaAnalyzedEvent] = []
    try:
        item = _create_item(db_session, sink)
        first, second = _png_bytes(81), _png_bytes(82)
        sha_first, sha_second = sha256_hex(first), sha256_hex(second)
        storage = _FakeStorage()
        service = _service(
            pg_engine,
            bodies={
                "https://cdn.example.invalid/drop1.png": first,
                "https://cdn.example.invalid/drop2.png": second,
            },
            storage=storage,
            ocr_engine=_FakeOcrEngine({sha_first: "drop first", sha_second: "drop second"}),
            published=published,
        )
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/drop1.png", MediaType.IMAGE))
        await service.handle(_job_payload(item.id, "https://cdn.example.invalid/drop2.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "drop first\ndrop second"
        assert _ocr_index(storage, item.id) == [sha_first, sha_second]

        del storage.objects[(storage.media_bucket, f"media/{sha_second}.ocr")]
        empty_service = _service(
            pg_engine,
            bodies={
                "https://cdn.example.invalid/drop1.png": first,
                "https://cdn.example.invalid/drop2.png": second,
            },
            storage=storage,
            ocr_engine=_EmptyOcrEngine(),
            published=published,
        )
        await empty_service.handle(_job_payload(item.id, "https://cdn.example.invalid/drop1.png", MediaType.IMAGE))
        assert _item_ocr_text(db_session, item.id) == "drop first"
        assert _ocr_index(storage, item.id) == [sha_first]
    finally:
        _cleanup(db_session, sink)
