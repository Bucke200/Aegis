"""Media integration tests against the Compose stack (Postgres, RabbitMQ,
MinIO, real ClamAV).

Run with ``AEGIS_INTEGRATION=1`` plus ``AEGIS_TEST_DATABASE_URL`` and
``AEGIS_TEST_RABBITMQ_URL`` and the ``media`` profile up (MinIO and ClamAV
reachable). Without those the tests skip with explicit reasons; with
``AEGIS_MEDIA_REQUIRE_STACK=1`` (the nightly slice job) a reachable-stack
failure is a hard failure instead of a skip. Jobs use pre-stored ``s3://``
objects so no external fetch is needed; ``SafeFetcher`` itself is covered by
its own suite.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, delete, select, text
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import MediaAnalyzedEvent, MediaJob
from aegis.common.messaging import Producer, QueueConsumer, RetryPolicy, broker_channel
from aegis.common.models.collected import Account, Item, ItemVip, Media
from aegis.common.models.enums import DiscoveredVia, InputVariant, ItemType, MatchSource, MediaType, Source
from aegis.common.models.incidents import Detection, Incident
from aegis.common.models.reference import VIP
from aegis.common.storage import ObjectStorage, media_object_key, sha256_hex
from aegis.common.topology import MEDIA_ANALYZE, declare_topology
from aegis.detectors.intent import IntentClassifier
from aegis.pipeline.analysis import AnalysisWorker
from aegis.pipeline.clamav import ClamAvClient, ClamUnavailableError
from aegis.pipeline.keyframes import FfmpegFrameExtractor
from aegis.pipeline.media import MediaService

PNG_BYTES = b"\x89PNG\r\n\x1a\nintegration-png"
EICAR_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _stack_skip_reason() -> str:
    missing: list[str] = []
    if os.environ.get("AEGIS_INTEGRATION") != "1":
        missing.append("AEGIS_INTEGRATION=1")
    if not os.environ.get("AEGIS_TEST_DATABASE_URL"):
        missing.append("AEGIS_TEST_DATABASE_URL")
    if not os.environ.get("AEGIS_TEST_RABBITMQ_URL"):
        missing.append("AEGIS_TEST_RABBITMQ_URL")
    return f"the media stack tests need {', '.join(missing)} and the compose media profile (MinIO, ClamAV)"


STACK_REQUIRED = pytest.mark.skipif(
    os.environ.get("AEGIS_INTEGRATION") != "1"
    or not os.environ.get("AEGIS_TEST_DATABASE_URL")
    or not os.environ.get("AEGIS_TEST_RABBITMQ_URL"),
    reason=_stack_skip_reason(),
)


class _UnusedFetcher:
    async def fetch(self, url: str, **kwargs: Any) -> Any:
        raise AssertionError(f"unexpected fetch for {url}")


def _integration_settings() -> Settings:
    return Settings(clamav_host=os.environ.get("AEGIS_CLAMAV_HOST") or "localhost")


def _skip_or_fail(what: str, error: Exception) -> None:
    reason = f"{what} is not reachable for the media integration stack: {error}"
    if os.environ.get("AEGIS_MEDIA_REQUIRE_STACK") == "1":
        pytest.fail(reason)
    pytest.skip(reason)


async def _reachable_storage_and_clamav(settings: Settings) -> ObjectStorage:
    storage = ObjectStorage.from_settings(settings)
    try:
        storage.client.list_buckets()
    except Exception as error:
        _skip_or_fail("MinIO", error)
    try:
        await ClamAvClient(settings).scan(PNG_BYTES)
    except ClamUnavailableError as error:
        _skip_or_fail("ClamAV", error)
    return storage


def _create_item(db_session: Session) -> Item:
    suffix = uuid.uuid4().hex[:12]
    account = Account(
        source=Source.REPLAY,
        platform_account_id=f"media-integration-{suffix}",
        handle="media_integration_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    item = Item(
        source=Source.REPLAY,
        platform_item_id=f"post-{suffix}",
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/media-integration",
        raw={"text": "integration fixture"},
    )
    db_session.add(item)
    db_session.commit()
    db_session.refresh(item)
    return item


def _cleanup(db_session: Session, item: Item) -> None:
    account_id = item.account_id
    db_session.rollback()
    db_session.execute(delete(Media).where(Media.item_id == item.id))
    db_session.execute(delete(Media).where(Media.first_seen_item_id == item.id))
    db_session.execute(delete(Item).where(Item.id == item.id))
    if account_id is not None:
        db_session.execute(delete(Account).where(Account.id == account_id))
    db_session.commit()


def _job(item: Item, url: str, object_key: str, content_sha256: str) -> MediaJob:
    return MediaJob(
        kind="item_media",
        item_id=item.id,
        url=url,
        media_type=MediaType.IMAGE,
        platform_media_id="integration-media",
        object_key=object_key,
        content_sha256=content_sha256,
    )


@STACK_REQUIRED
async def test_media_job_flows_to_minio_row_via_queue(db_session: Session, pg_engine: Engine) -> None:
    settings = _integration_settings()
    storage = await _reachable_storage_and_clamav(settings)
    item = _create_item(db_session)
    sha = sha256_hex(PNG_BYTES)
    key = media_object_key(sha)
    storage.put_bytes(storage.media_bucket, key, PNG_BYTES, content_type="image/png")
    job = _job(item, f"s3://{storage.media_bucket}/{key}", key, sha)
    service = MediaService(
        fetcher=_UnusedFetcher(),
        storage=storage,
        scanner=ClamAvClient(settings),
        settings=settings,
        session_factory=lambda: Session(pg_engine),
        ocr_engine=_StackEmptyOcrEngine(),
        frame_extractor=_StackEmptyFrameExtractor(),
    )
    try:
        async with broker_channel(os.environ["AEGIS_TEST_RABBITMQ_URL"]) as channel:
            await declare_topology(channel)
            await channel.set_qos(prefetch_count=1)
            consumer = QueueConsumer(
                channel,
                MEDIA_ANALYZE,
                service.handle,
                retry_policy=RetryPolicy(max_attempts=5),
                pass_message_context=True,
            )
            await consumer.start()
            await Producer(channel).publish_raw(
                MEDIA_ANALYZE,
                json.dumps(job.model_dump(mode="json", by_alias=True)).encode(),
            )
            row: Media | None = None
            for _ in range(75):
                with Session(pg_engine) as poll_session:
                    row = poll_session.execute(select(Media).where(Media.content_sha256 == sha)).scalar_one_or_none()
                    if row is not None:
                        break
                await asyncio.sleep(0.2)
            assert row is not None
            assert row.object_key == key
            assert row.mime_type == "image/png"
            assert row.size_bytes == len(PNG_BYTES)
            assert row.source_url is None
            assert storage.get_bytes(storage.media_bucket, key) == PNG_BYTES
    finally:
        _cleanup(db_session, item)
        with contextlib.suppress(Exception):
            storage.delete(storage.media_bucket, key)


@STACK_REQUIRED
async def test_real_clamav_rejects_eicar(db_session: Session, pg_engine: Engine) -> None:
    settings = _integration_settings()
    storage = await _reachable_storage_and_clamav(settings)
    # Real ClamAV detects EICAR only as the canonical 68-byte test file (or
    # extracted from a container); EICAR embedded in a PNG is deliberately
    # not detected (Cisco-Talos/clamav#1277), so prove the canonical file is
    # FOUND here and that the worker stores no row for it. The canonical
    # file is not an allowlisted image, so the worker rejects it at sniffing
    # before storage; the FOUND->skip worker path is covered by the fake
    # clamd unit tests.
    assert len(EICAR_BYTES) == 68
    scan = await ClamAvClient(settings).scan(EICAR_BYTES)
    assert scan.infected is True
    assert scan.virus_name is not None
    assert "Eicar" in scan.virus_name
    item = _create_item(db_session)
    body = EICAR_BYTES
    sha = sha256_hex(body)
    prestored_key = media_object_key(sha)
    # The infected pre-stored object remains in aegis-media unreferenced by any
    # media row (never served; WP-09 only serves row-linked artifacts); its
    # prune lifecycle is operator responsibility, and it is deliberately not
    # deleted on FOUND (evidence preservation).
    storage.put_bytes(storage.media_bucket, prestored_key, body, content_type="image/png")
    service = MediaService(
        fetcher=_UnusedFetcher(),
        storage=storage,
        scanner=ClamAvClient(settings),
        settings=settings,
        session_factory=lambda: Session(pg_engine),
        ocr_engine=_StackEmptyOcrEngine(),
        frame_extractor=_StackEmptyFrameExtractor(),
    )
    try:
        await service.handle(
            _job(item, f"s3://{storage.media_bucket}/{prestored_key}", prestored_key, sha).model_dump(
                mode="json", by_alias=True
            )
        )
        with Session(pg_engine) as check_session:
            row = check_session.execute(select(Media).where(Media.content_sha256 == sha)).scalar_one_or_none()
        assert row is None
        assert storage.object_exists(storage.media_bucket, prestored_key)
    finally:
        _cleanup(db_session, item)
        with contextlib.suppress(Exception):
            storage.delete(storage.media_bucket, prestored_key)


STACK_OCR_TEXT = "I will shoot asha example with a gun tomorrow"

GOOD_STAGE2_RESPONSE: dict[str, Any] = {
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


class _StackFakeToxicityScorer:
    model_version = "fake-toxicity-stack"

    def score(self, text: str) -> float:
        return 0.0


class _StackFakeLlmClient:
    model_version = "fake-llm-stack"

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls = 0

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls += 1
        return self.responses.pop(0)


class _StackFakeEmbedder:
    def embed(self, data: bytes) -> list[float]:
        return [1.0] + [0.0] * 511


class _StackFakeOcrEngine:
    """Canned OCR text for any frame; real PaddleOCR weights are owed manual."""

    def recognize(self, data: bytes) -> str:
        return STACK_OCR_TEXT


class _StackEmptyOcrEngine:
    def recognize(self, data: bytes) -> str:
        return ""


class _StackEmptyFrameExtractor:
    def extract(self, data: bytes) -> list[bytes]:
        return []


def _make_stack_video(ffmpeg: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "clip.mp4"
        command = [
            ffmpeg,
            "-y",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=64x64:r=10:d=1",
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=64x64:r=10:d=1",
            "-filter_complex",
            "[0:v][1:v]concat=n=2:v=1[v]",
            "-map",
            "[v]",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(out),
        ]
        completed = subprocess.run(command, capture_output=True, timeout=120, check=False)
        if completed.returncode != 0 or not out.exists():
            raise RuntimeError(f"ffmpeg video generation failed with exit code {completed.returncode}")
        return out.read_bytes()


@STACK_REQUIRED
async def test_stack_video_keyframes_ocr_incident(db_session: Session, pg_engine: Engine) -> None:
    settings = _integration_settings()
    storage = await _reachable_storage_and_clamav(settings)
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg is None:
        _skip_or_fail("ffmpeg", RuntimeError("ffmpeg not found on PATH"))
    assert ffmpeg is not None
    try:
        video_bytes = _make_stack_video(ffmpeg)
    except Exception as error:
        _skip_or_fail("ffmpeg video generation", error)
        raise AssertionError("unreachable") from error

    extractor = FfmpegFrameExtractor(
        scene_threshold=0.1,
        min_gap_seconds=0.5,
        max_frames=30,
        timeout_seconds=60.0,
        ffmpeg_path=ffmpeg,
    )
    frames = extractor.extract(video_bytes)
    assert frames

    item = _create_item(db_session)
    vip = VIP(name=f"Stack OCR VIP {uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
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

    sha = sha256_hex(video_bytes)
    key = media_object_key(sha)
    segment_key = f"{key}.ocr"
    storage.put_bytes(storage.media_bucket, key, video_bytes, content_type="video/mp4")
    published: list[MediaAnalyzedEvent] = []

    async def publish(event: MediaAnalyzedEvent) -> None:
        published.append(event)

    service = MediaService(
        fetcher=_UnusedFetcher(),
        storage=storage,
        scanner=ClamAvClient(settings),
        settings=settings,
        session_factory=lambda: Session(pg_engine),
        embedder=_StackFakeEmbedder(),  # type: ignore[arg-type]
        ocr_engine=_StackFakeOcrEngine(),
        frame_extractor=extractor,
        publish_media_analyzed=publish,
    )
    job = MediaJob(
        kind="item_media",
        item_id=item.id,
        url=f"s3://{storage.media_bucket}/{key}",
        media_type=MediaType.VIDEO,
        platform_media_id="stack-video",
        object_key=key,
        content_sha256=sha,
    )
    try:
        await service.handle(job.model_dump(mode="json", by_alias=True))

        with Session(pg_engine) as check_session:
            row = check_session.execute(select(Media).where(Media.content_sha256 == sha)).scalar_one_or_none()
            assert row is not None
            assert row.mime_type == "video/mp4"
            assert row.phash is None
            stored_text = check_session.execute(select(Item.ocr_text).where(Item.id == item.id)).scalar_one()
        assert stored_text is not None
        assert "shoot asha example" in stored_text
        assert storage.get_bytes(storage.media_bucket, segment_key).decode() == "\n".join(
            [STACK_OCR_TEXT] * len(frames)
        )
        assert len(published) == 1
        assert published[0].ocr_text == stored_text

        client = _StackFakeLlmClient([GOOD_STAGE2_RESPONSE])
        worker = AnalysisWorker(
            toxicity_scorer=_StackFakeToxicityScorer(),  # type: ignore[arg-type]
            classifier=IntentClassifier(client),  # type: ignore[arg-type]
        )
        outcome = await worker.handle_media_analyzed(published[0].model_dump(mode="json", by_alias=True))
        assert client.calls == 1
        assert outcome.created is True
        assert outcome.risk_score >= 0.30
        with Session(pg_engine) as check_session:
            detectors = set(
                check_session.execute(
                    select(Detection.detector).where(
                        Detection.item_id == item.id,
                        Detection.input_variant == InputVariant.OCR_TEXT,
                    )
                ).scalars()
            )
            assert "text_lexicon" in detectors
            assert "text_intent_llm" in detectors
            incident = check_session.execute(select(Incident).where(Incident.item_id == item.id)).scalar_one()
            assert incident.id == outcome.incident_id
    finally:
        with Session(pg_engine) as clean_session:
            clean_session.execute(
                text("DELETE FROM outbox WHERE payload->>'item_id' = :item_id"),
                {"item_id": str(item.id)},
            )
            clean_session.execute(delete(Detection).where(Detection.item_id == item.id))
            clean_session.execute(delete(ItemVip).where(ItemVip.item_id == item.id))
            clean_session.commit()
        _cleanup(db_session, item)
        db_session.rollback()
        db_session.execute(delete(VIP).where(VIP.id == vip.id))
        db_session.commit()
        with contextlib.suppress(Exception):
            storage.delete(storage.media_bucket, key)
        with contextlib.suppress(Exception):
            storage.delete(storage.media_bucket, segment_key)
