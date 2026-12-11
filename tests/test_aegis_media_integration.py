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
import uuid
from typing import Any

import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import MediaJob
from aegis.common.messaging import Producer, QueueConsumer, RetryPolicy, broker_channel
from aegis.common.models.collected import Account, Item, Media
from aegis.common.models.enums import DiscoveredVia, ItemType, MediaType, Source
from aegis.common.storage import ObjectStorage, media_object_key, sha256_hex
from aegis.common.topology import MEDIA_ANALYZE, declare_topology
from aegis.pipeline.clamav import ClamAvClient, ClamUnavailableError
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
