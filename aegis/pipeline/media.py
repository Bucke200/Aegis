"""Media worker consuming ``media.analyze``.

Downloads (or reads pre-stored ``s3://`` objects) fail closed: per-type size
caps, magic-byte MIME sniffing, and a ClamAV scan must all pass before any
clean bytes are stored in the media bucket and a ``media`` row is committed.
The consumer acks only after the handler returns, so the row commit precedes
the ack. Image rows are then fingerprinted and matched in a follow-up
transaction, and the worker publishes one ``media.analyzed`` event per
finishing image job (per-job rather than per-item, flagged in WP-21); video
and file rows log ``fingerprint_deferred`` and publish nothing. Fingerprinting
deviates from the design's ``imagehash`` naming: it uses
``aegis.common.images`` (Pillow), because task 5.2 reference rows already store
pHash/dHash values in that module's 64-bit hex format, so the same format must
be used on both sides of a match (flagged in WP-21).
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Protocol

import filetype
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.db import get_session_factory
from aegis.common.events import MediaAnalyzedEvent, MediaJob, MediaJobKind, parse_media_job
from aegis.common.images import InvalidImageError, hash_image
from aegis.common.logging import configure_logging, get_logger
from aegis.common.media_types import ALLOWED_IMAGE_CONTENT_TYPES, ALLOWED_MEDIA_CONTENT_TYPES
from aegis.common.messaging import (
    MessageContext,
    PermanentMessageError,
    Producer,
    QueueConsumer,
    RetryPolicy,
    broker_channel,
)
from aegis.common.models.collected import Item, Media
from aegis.common.models.enums import MediaType
from aegis.common.safe_fetch import BlockedDestinationError, FetchError, FetchResult, FetchTooLargeError, SafeFetcher
from aegis.common.storage import MissingObjectError, ObjectStorage, media_object_key, sha256_hex
from aegis.common.topology import MEDIA_ANALYZE, MEDIA_ANALYZED, declare_topology
from aegis.pipeline.clamav import ClamAvClient, ClamScanResult
from aegis.pipeline.embedding import MediaEmbedder, get_media_embedder
from aegis.pipeline.matching import apply_media_matches


class MediaFetcher(Protocol):
    """The ``SafeFetcher`` surface the media worker depends on."""

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        accept: str | None = None,
        method: str = "GET",
        proxy: str | None = None,
    ) -> FetchResult: ...


class ClamScanner(Protocol):
    """The ``ClamAvClient`` surface the media worker depends on."""

    async def scan(self, data: bytes) -> ClamScanResult: ...


def sniff_content_type(data: bytes) -> str | None:
    """Return the MIME type from magic bytes, never from a response header.

    ``filetype`` has no WebM type, so an EBML header carrying the ``webm``
    DocType is recognised directly.
    """

    kind = filetype.guess(data)
    if kind is not None:
        mime: str = str(kind.mime)
        return mime
    if data[:4] == b"\x1a\x45\xdf\xa3" and b"webm" in data[:128]:
        return "video/webm"
    return None


MEDIA_OBJECT_KEY_RE = re.compile(r"media/[0-9a-f]{64}")


def _is_content_sha_unique_violation(error: IntegrityError) -> bool:
    """True only for a unique violation on the ``content_sha256`` constraint."""

    orig = error.orig
    code = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    if code != "23505":
        return False
    diag = getattr(orig, "diag", None)
    constraint_name = getattr(diag, "constraint_name", None) if diag is not None else None
    if constraint_name:
        return "content_sha256" in str(constraint_name)
    return "content_sha256" in str(orig)


@dataclass(frozen=True, slots=True)
class _Obtained:
    content: bytes
    prestored_key: str | None
    source_url: str | None


class MediaService:
    """Handles ``media.analyze`` jobs: safe download, scan, dedup, storage."""

    def __init__(
        self,
        *,
        fetcher: MediaFetcher,
        storage: ObjectStorage,
        scanner: ClamScanner,
        settings: Settings | None = None,
        session_factory: Callable[[], Session] | None = None,
        embedder: MediaEmbedder | None = None,
        publish_media_analyzed: Callable[[MediaAnalyzedEvent], Awaitable[None]] | None = None,
    ) -> None:
        self._fetcher = fetcher
        self._storage = storage
        self._scanner = scanner
        self._settings = settings if settings is not None else get_settings()
        self._session_factory = session_factory or get_session_factory()
        self._embedder = embedder
        self._publish_media_analyzed = publish_media_analyzed
        self.log = get_logger(__name__)

    async def handle(self, payload: dict[str, Any], context: MessageContext | None = None) -> None:
        """Handle one media job; ack happens only after the final commit returns."""

        try:
            job = parse_media_job(payload)
        except (ValidationError, ValueError) as error:
            raise PermanentMessageError(f"invalid media job payload: {error}") from error
        if job.kind is MediaJobKind.ACCOUNT_PROFILE:
            self.log.info(
                "media_account_profile_deferred",
                item_id=str(job.item_id) if job.item_id is not None else None,
                account_id=str(job.account_id) if job.account_id is not None else None,
                platform_media_id=job.platform_media_id,
            )
            return
        if job.item_id is None:
            raise PermanentMessageError("item_media job requires item_id")
        if not await asyncio.to_thread(self._item_exists, job.item_id):
            raise PermanentMessageError(f"item {job.item_id} not found")

        cap = self._cap_for(job.media_type)
        obtained = await self._obtain(job, cap)
        if obtained is None:
            return
        content = obtained.content

        sniffed = sniff_content_type(content)
        if not self._sniff_matches(job.media_type, sniffed):
            self.log.info(
                "skipped_type",
                item_id=str(job.item_id),
                declared_type=job.media_type.value,
                sniffed_type=sniffed,
                platform_media_id=job.platform_media_id,
            )
            return
        assert sniffed is not None

        scan = await self._scanner.scan(content)
        if scan.infected:
            self.log.info(
                "skipped_infected",
                item_id=str(job.item_id),
                virus_name=scan.virus_name,
                platform_media_id=job.platform_media_id,
            )
            return

        content_sha256 = sha256_hex(content)
        await asyncio.to_thread(
            self._persist,
            job,
            content,
            sniffed,
            content_sha256,
            obtained.prestored_key,
            obtained.source_url,
        )
        event = await self._fingerprint_after_persist(job, content, sniffed, content_sha256)
        if event is not None and self._publish_media_analyzed is not None:
            await self._publish_media_analyzed(event)

    async def _fingerprint_after_persist(
        self, job: MediaJob, content: bytes, mime_type: str, content_sha256: str
    ) -> MediaAnalyzedEvent | None:
        if mime_type not in ALLOWED_IMAGE_CONTENT_TYPES:
            self.log.info(
                "fingerprint_deferred",
                item_id=str(job.item_id),
                mime_type=mime_type,
                declared_type=job.media_type.value,
                platform_media_id=job.platform_media_id,
            )
            return None
        embedder = self._embedder or get_media_embedder(self._settings)
        try:
            phash_value, dhash_value, embedding = await asyncio.to_thread(self._hash_and_embed, content, embedder)
        except InvalidImageError:
            self.log.info(
                "fingerprint_invalid_image",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
            )
            return None
        return await asyncio.to_thread(
            self._fingerprint_and_match,
            job,
            content_sha256,
            phash_value,
            dhash_value,
            embedding,
        )

    @staticmethod
    def _hash_and_embed(content: bytes, embedder: MediaEmbedder) -> tuple[str, str, list[float]]:
        phash_value, dhash_value = hash_image(content)
        return phash_value, dhash_value, list(embedder.embed(content))

    def _fingerprint_and_match(
        self,
        job: MediaJob,
        content_sha256: str,
        phash_value: str,
        dhash_value: str,
        embedding: list[float],
    ) -> MediaAnalyzedEvent | None:
        with self._transaction() as session:
            row = self._media_by_sha(session, content_sha256, for_update=True)
            if row is None or job.item_id is None:
                return None
            if row.phash is None:
                row.phash = phash_value
            if row.dhash is None:
                row.dhash = dhash_value
            if row.embedding is None:
                row.embedding = list(embedding)
            session.flush()
            anchor_item = session.get(Item, job.item_id)
            if anchor_item is None:
                raise PermanentMessageError(f"item {job.item_id} not found")
            result = apply_media_matches(
                session,
                media=row,
                item=anchor_item,
                min_gap_hours=self._settings.repurposed_min_gap_hours,
            )
            return MediaAnalyzedEvent(item_id=anchor_item.id, vip_links=result.vip_links, repurposed=result.repurposed)

    def _cap_for(self, media_type: MediaType) -> int:
        if media_type is MediaType.IMAGE:
            return self._settings.media_max_image_bytes
        if media_type is MediaType.VIDEO:
            return self._settings.media_max_video_bytes
        return self._settings.media_max_file_bytes

    @staticmethod
    def _sniff_matches(declared: MediaType, sniffed: str | None) -> bool:
        if sniffed is None or sniffed not in ALLOWED_MEDIA_CONTENT_TYPES:
            return False
        if declared is MediaType.FILE:
            return True
        if declared is MediaType.IMAGE:
            return sniffed in ALLOWED_IMAGE_CONTENT_TYPES
        return sniffed not in ALLOWED_IMAGE_CONTENT_TYPES

    async def _obtain(self, job: MediaJob, cap: int) -> _Obtained | None:
        if job.url.startswith("s3://"):
            key = self._s3_key(job)
            try:
                size = await asyncio.to_thread(self._storage.stat_size, self._storage.media_bucket, key)
            except MissingObjectError as error:
                raise PermanentMessageError(f"media object not found: {key}") from error
            except Exception as error:
                if getattr(error, "code", None) == "NoSuchKey":
                    raise PermanentMessageError(f"media object not found: {key}") from error
                raise
            if size > cap:
                self.log.info("skipped_oversize", item_id=str(job.item_id), size_bytes=size, cap_bytes=cap)
                return None
            data = await asyncio.to_thread(self._storage.get_bytes, self._storage.media_bucket, key)
            if len(data) > cap:
                self.log.info("skipped_oversize", item_id=str(job.item_id), size_bytes=len(data), cap_bytes=cap)
                return None
            return _Obtained(content=data, prestored_key=key, source_url=None)
        try:
            fetched = await self._fetcher.fetch(job.url, max_bytes=cap)
        except FetchTooLargeError:
            self.log.info("skipped_oversize", item_id=str(job.item_id), cap_bytes=cap)
            return None
        except BlockedDestinationError as error:
            raise PermanentMessageError(f"media destination blocked: {error}") from error
        if fetched.status >= 400:
            raise FetchError(f"fetch failed with HTTP {fetched.status}")
        if len(fetched.body) > cap:
            self.log.info("skipped_oversize", item_id=str(job.item_id), size_bytes=len(fetched.body), cap_bytes=cap)
            return None
        return _Obtained(content=fetched.body, prestored_key=None, source_url=job.url)

    def _s3_key(self, job: MediaJob) -> str:
        """Resolve and validate the pre-stored key: exactly ``media/{sha256}``."""

        if job.object_key:
            key = job.object_key
        elif job.content_sha256:
            key = media_object_key(job.content_sha256)
        else:
            key = job.url.removeprefix("s3://").lstrip("/")
            bucket = self._storage.media_bucket
            if key.startswith(f"{bucket}/"):
                key = key[len(bucket) + 1 :]
        if MEDIA_OBJECT_KEY_RE.fullmatch(key) is None:
            raise PermanentMessageError(f"invalid media object key: {key!r}")
        return key

    def _item_exists(self, item_id: uuid.UUID) -> bool:
        session = self._session_factory()
        try:
            return session.get(Item, item_id) is not None
        finally:
            session.close()

    @contextmanager
    def _transaction(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _persist(
        self,
        job: MediaJob,
        content: bytes,
        mime_type: str,
        content_sha256: str,
        prestored_key: str | None,
        source_url: str | None,
    ) -> None:
        canonical_key = media_object_key(content_sha256)
        with self._transaction() as session:
            existing = self._media_by_sha(session, content_sha256)
            if existing is not None:
                self.log.info(
                    "media_dedup_existing",
                    item_id=str(job.item_id),
                    content_sha256=content_sha256,
                    object_key=existing.object_key,
                )
                return
            if prestored_key != canonical_key:
                self._storage.put_bytes(
                    self._storage.media_bucket,
                    canonical_key,
                    content,
                    content_type=mime_type,
                )
            row = Media(
                item_id=job.item_id,
                first_seen_item_id=job.item_id,
                content_sha256=content_sha256,
                object_key=canonical_key,
                type=job.media_type,
                mime_type=mime_type,
                size_bytes=len(content),
                source_url=source_url,
            )
            try:
                with session.begin_nested():
                    session.add(row)
                    session.flush()
            except IntegrityError as error:
                if not _is_content_sha_unique_violation(error):
                    raise
                existing = self._media_by_sha(session, content_sha256, for_update=True)
                if existing is None:
                    raise
                self.log.info(
                    "media_dedup_concurrent",
                    item_id=str(job.item_id),
                    content_sha256=content_sha256,
                    object_key=existing.object_key,
                )

    @staticmethod
    def _media_by_sha(session: Session, content_sha256: str, *, for_update: bool = False) -> Media | None:
        statement = select(Media).where(Media.content_sha256 == content_sha256)
        if for_update:
            statement = statement.with_for_update()
        return session.execute(statement).scalar_one_or_none()


async def run_media_worker(service: MediaService | None = None) -> None:
    """Consume ``media.analyze`` with prefetch 1 until stopped."""

    configure_logging()
    log = get_logger("media")
    settings = get_settings()
    active_service = service
    if active_service is None:
        active_service = MediaService(
            fetcher=SafeFetcher(settings),
            storage=ObjectStorage.from_settings(settings),
            scanner=ClamAvClient(settings),
            settings=settings,
            embedder=get_media_embedder(settings),
        )
    async with broker_channel() as channel:
        await declare_topology(channel)
        producer = Producer(channel)

        async def publish_media_analyzed(event: MediaAnalyzedEvent) -> None:
            await producer.publish_raw(
                MEDIA_ANALYZED,
                json.dumps(event.model_dump(mode="json", by_alias=True)).encode(),
            )

        active_service._publish_media_analyzed = publish_media_analyzed
        await channel.set_qos(prefetch_count=1)
        consumer = QueueConsumer(
            channel,
            MEDIA_ANALYZE,
            active_service.handle,
            retry_policy=RetryPolicy(max_attempts=5),
            pass_message_context=True,
        )
        await consumer.start()
        log.info("media_consumer_started")
        await asyncio.Event().wait()


def main() -> None:
    """Run the media consumer."""

    asyncio.run(run_media_worker())


if __name__ == "__main__":
    main()
