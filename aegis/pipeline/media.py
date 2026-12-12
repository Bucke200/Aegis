"""Media worker consuming ``media.analyze``.

Downloads (or reads pre-stored ``s3://`` objects) fail closed: per-type size
caps, magic-byte MIME sniffing, and a ClamAV scan must all pass before any
clean bytes are stored in the media bucket and a ``media`` row is committed.
The consumer acks only after the handler returns, so the row commit precedes
the ack. Image rows are fingerprinted, matched, and OCR'd in a follow-up
transaction, and the worker publishes one ``media.analyzed`` event per
finishing image job (per-job rather than per-item, flagged in WP-21). Each
medium's OCR text is stored as a schema-free ``media/{sha}.ocr`` segment in
the media bucket before that transaction; inside it the worker locks the
item row and rebuilds ``items.ocr_text`` from a per-item segment index
(``media/item-{item_id}.ocr-index.json`` in the media bucket: segment shas
in append order). Every rebuild reconciles candidate shas in order:
the item's own media rows in ``first_seen_at``, ``id`` order (the media
table has no ``created_at`` column) whose segment exists, then index-only
repost shas in append order, then the current job's sha; segments that
are missing are excluded and dropped from the rewritten index. The index
is written back inside the transaction before commit (a rollback after
that put still converges on the next rebuild, because the index and the
segments are the durable manifest), and the published ``media.analyzed``
``ocr_text`` is the same aggregate string persisted to the item, so a
repost keeps segments contributed by earlier jobs for the same item. On
a dedup hit whose row belongs to another (owner) item, that owner's
aggregate is also rebuilt in the same transaction (its ``ocr_text``
becomes search-visible now), but no ``media.analyzed`` event is published
for the owner: its OCR detections refresh on its next media event.
Video rows extract ephemeral ffmpeg keyframes: each frame is hashed, embedded,
OCR'd, and matched in memory through a detached media value (no frame rows
exist), frame OCR is appended into the video's segment,
and a video job with extracted frames publishes ``media.analyzed`` like an
image; a video with no extracted frames logs and publishes nothing.
Fingerprinting deviates from the design's ``imagehash`` naming: it uses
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
from datetime import UTC, datetime
from typing import Any, Protocol

import filetype
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.db import get_session_factory
from aegis.common.events import (
    AccountEmbeddedEvent,
    MediaAnalyzedEvent,
    MediaJob,
    MediaJobKind,
    MediaVipLink,
    RepurposedMediaRef,
    parse_media_job,
)
from aegis.common.images import InvalidImageError, hash_image
from aegis.common.logging import configure_logging, get_logger
from aegis.common.media_types import (
    ALLOWED_IMAGE_CONTENT_TYPES,
    ALLOWED_MEDIA_CONTENT_TYPES,
    ALLOWED_VIDEO_CONTENT_TYPES,
)
from aegis.common.messaging import (
    MessageContext,
    PermanentMessageError,
    Producer,
    QueueConsumer,
    RetryPolicy,
    broker_channel,
)
from aegis.common.models.collected import Account, Item, Media
from aegis.common.models.enums import MediaType
from aegis.common.models.reference import OfficialAccount
from aegis.common.safe_fetch import BlockedDestinationError, FetchError, FetchResult, FetchTooLargeError, SafeFetcher
from aegis.common.storage import MissingObjectError, ObjectStorage, media_object_key, sha256_hex
from aegis.common.topology import ACCOUNT_EMBEDDED_ROUTING_KEY, MEDIA_ANALYZE, MEDIA_ANALYZED, declare_topology
from aegis.pipeline.clamav import ClamAvClient, ClamScanResult
from aegis.pipeline.embedding import MediaEmbedder, SentenceEmbedder, get_media_embedder, get_sentence_embedder
from aegis.pipeline.keyframes import FfmpegFrameExtractor, FrameExtractor
from aegis.pipeline.matching import apply_frame_media_matches, apply_media_matches
from aegis.pipeline.ocr import OcrEngine, get_ocr_engine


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


@dataclass(frozen=True, slots=True)
class _ProfileSubject:
    official: bool
    subject_id: uuid.UUID
    bio: str | None
    avatar_url: str | None
    avatar_object_key: str | None


def _ocr_segment_key(content_sha256: str) -> str:
    """Build the per-media OCR segment key: ``media/{sha256}.ocr``."""

    return f"{media_object_key(content_sha256)}.ocr"


def _ocr_index_key(item_id: uuid.UUID) -> str:
    """Build the per-item OCR segment index key: ``media/item-{item_id}.ocr-index.json``."""

    return f"media/item-{item_id}.ocr-index.json"


@dataclass(frozen=True, slots=True)
class _FrameFingerprint:
    index: int
    phash: str
    dhash: str
    embedding: list[float]
    ocr_text: str | None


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
        ocr_engine: OcrEngine | None = None,
        frame_extractor: FrameExtractor | None = None,
        publish_media_analyzed: Callable[[MediaAnalyzedEvent], Awaitable[None]] | None = None,
        sentence_embedder: SentenceEmbedder | None = None,
        publish_account_embedded: Callable[[AccountEmbeddedEvent], Awaitable[None]] | None = None,
    ) -> None:
        self._fetcher = fetcher
        self._storage = storage
        self._scanner = scanner
        self._settings = settings if settings is not None else get_settings()
        self._session_factory = session_factory or get_session_factory()
        self._embedder = embedder
        self._ocr_engine = ocr_engine
        self._frame_extractor = frame_extractor
        self._publish_media_analyzed = publish_media_analyzed
        self._sentence_embedder = sentence_embedder
        self._publish_account_embedded = publish_account_embedded
        self.log = get_logger(__name__)

    async def handle(self, payload: dict[str, Any], context: MessageContext | None = None) -> None:
        """Handle one media job; ack happens only after the final commit returns."""

        try:
            job = parse_media_job(payload)
        except (ValidationError, ValueError) as error:
            raise PermanentMessageError(f"invalid media job payload: {error}") from error
        if job.kind is MediaJobKind.ACCOUNT_PROFILE:
            await self._handle_account_profile(job)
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
        event = await self._analyze_after_persist(job, content, sniffed, content_sha256)
        if event is not None and self._publish_media_analyzed is not None:
            await self._publish_media_analyzed(event)

    async def _handle_account_profile(self, job: MediaJob) -> None:
        if job.official_account_id is not None:
            subject = await asyncio.to_thread(self._load_official_profile, job.official_account_id)
        elif job.account_id is not None:
            subject = await asyncio.to_thread(self._load_account_profile, job.account_id)
        else:
            self.log.warning("account_profile_without_subject")
            return
        if subject is None:
            self.log.warning(
                "account_profile_subject_missing",
                official=subject.official if subject is not None else job.official_account_id is not None,
                subject_id=str(job.official_account_id or job.account_id),
            )
            return
        avatar_bytes, avatar_failed = await self._obtain_avatar_bytes(subject)
        avatar_phash: str | None = None
        avatar_embedding: list[float] | None = None
        if avatar_bytes is not None:
            embedder = self._embedder or get_media_embedder(self._settings)
            try:
                avatar_phash, avatar_embedding = await asyncio.to_thread(self._hash_avatar, avatar_bytes, embedder)
            except InvalidImageError:
                avatar_failed = True
                self.log.info("account_profile_avatar_invalid_image", subject_id=str(subject.subject_id))
            except Exception as error:
                avatar_failed = True
                self.log.info(
                    "account_profile_avatar_embed_failed",
                    subject_id=str(subject.subject_id),
                    error_type=type(error).__name__,
                )
        bio_embedding: list[float] | None = None
        if subject.bio:
            sentence_embedder = self._sentence_embedder or get_sentence_embedder(self._settings)
            try:
                bio_embedding = await asyncio.to_thread(sentence_embedder.embed, subject.bio)
            except Exception as error:
                self.log.info(
                    "account_profile_bio_embed_failed",
                    subject_id=str(subject.subject_id),
                    error_type=type(error).__name__,
                )
        avatar_present = bool(subject.avatar_object_key or subject.avatar_url)
        bio_present = bool(subject.bio)
        avatar_ready = not avatar_present or (
            not avatar_failed and avatar_phash is not None and avatar_embedding is not None
        )
        bio_ready = not bio_present or bio_embedding is not None
        await asyncio.to_thread(self._store_profile_embeddings, subject, avatar_phash, avatar_embedding, bio_embedding)
        if self._publish_account_embedded is not None:
            event = AccountEmbeddedEvent(
                account_id=None if subject.official else subject.subject_id,
                official_account_id=subject.subject_id if subject.official else None,
                avatar_ready=avatar_ready,
                bio_ready=bio_ready,
            )
            await self._publish_account_embedded(event)
        if subject.official and not (avatar_ready and bio_ready):
            await asyncio.to_thread(self._record_official_embedding_failure, subject.subject_id)

    async def _obtain_avatar_bytes(self, subject: _ProfileSubject) -> tuple[bytes | None, bool]:
        """Return (bytes, failed); failed is True only when a present avatar could not be obtained."""

        if subject.avatar_object_key:
            try:
                data = await asyncio.to_thread(
                    self._storage.get_bytes, self._storage.media_bucket, subject.avatar_object_key
                )
            except Exception as error:
                self.log.info(
                    "account_profile_avatar_object_missing",
                    subject_id=str(subject.subject_id),
                    error_type=type(error).__name__,
                )
                return None, True
            return data, False
        if subject.avatar_url:
            try:
                fetched = await self._fetcher.fetch(subject.avatar_url, max_bytes=self._settings.media_max_image_bytes)
            except Exception as error:
                self.log.info(
                    "account_profile_avatar_fetch_failed",
                    subject_id=str(subject.subject_id),
                    error_type=type(error).__name__,
                )
                return None, True
            if fetched.status >= 400:
                self.log.info(
                    "account_profile_avatar_fetch_failed",
                    subject_id=str(subject.subject_id),
                    status=fetched.status,
                )
                return None, True
            return fetched.body, False
        return None, False

    @staticmethod
    def _hash_avatar(data: bytes, embedder: MediaEmbedder) -> tuple[str, list[float]]:
        phash_value, _dhash_value = hash_image(data)
        return phash_value, list(embedder.embed(data))

    def _load_account_profile(self, account_id: uuid.UUID) -> _ProfileSubject | None:
        session = self._session_factory()
        try:
            account = session.get(Account, account_id)
            if account is None:
                return None
            return _ProfileSubject(
                official=False,
                subject_id=account.id,
                bio=account.bio,
                avatar_url=account.avatar_url,
                avatar_object_key=None,
            )
        finally:
            session.close()

    def _load_official_profile(self, official_account_id: uuid.UUID) -> _ProfileSubject | None:
        session = self._session_factory()
        try:
            official = session.get(OfficialAccount, official_account_id)
            if official is None:
                return None
            return _ProfileSubject(
                official=True,
                subject_id=official.id,
                bio=official.bio,
                avatar_url=None,
                avatar_object_key=official.avatar_object_key,
            )
        finally:
            session.close()

    def _store_profile_embeddings(
        self,
        subject: _ProfileSubject,
        avatar_phash: str | None,
        avatar_embedding: list[float] | None,
        bio_embedding: list[float] | None,
    ) -> None:
        """Write fresh embeddings; legitimately absent components clear stale values to NULL.

        A present component that failed to embed keeps its stored value
        (the ``account.embedded`` event reports it unready, so finalize
        treats the row partial). An official write stamps
        ``profile_refreshed_at`` and resets ``embedding_failures`` only
        when every present component succeeded (legitimately absent
        components count as success), so the config sweep can recover
        rows scored before a *successful* refresh; a partial failure
        leaves any prior stamp untouched (the caller records the
        failure separately).
        """

        with self._transaction() as session:
            account_row = None if subject.official else session.get(Account, subject.subject_id)
            official_row = session.get(OfficialAccount, subject.subject_id) if subject.official else None
            row = official_row if subject.official else account_row
            if row is None:
                return
            if subject.avatar_url or subject.avatar_object_key:
                if avatar_phash is not None:
                    row.avatar_phash = avatar_phash
                if avatar_embedding is not None:
                    row.avatar_embedding = list(avatar_embedding)
            else:
                row.avatar_phash = None
                row.avatar_embedding = None
            if subject.bio:
                if bio_embedding is not None:
                    row.bio_embedding = list(bio_embedding)
            else:
                row.bio_embedding = None
            avatar_ok = not (subject.avatar_url or subject.avatar_object_key) or (
                avatar_phash is not None and avatar_embedding is not None
            )
            bio_ok = not subject.bio or bio_embedding is not None
            if subject.official and official_row is not None and avatar_ok and bio_ok:
                official_row.profile_refreshed_at = datetime.now(UTC)
                official_row.embedding_failures = 0
            session.flush()

    def _record_official_embedding_failure(self, official_account_id: uuid.UUID) -> None:
        """Increment the official failure counter in its own committed transaction.

        Runs only after the embedded event publish succeeds, so a
        broker publish failure retries the job without counting an
        embedding failure (each retry recomputes the embedding
        outcome; a still-failing publish then records exactly once);
        the sweep cap reads the counter to stop re-enqueueing
        permanently failing officials.
        """

        with self._transaction() as session:
            official_row = session.get(OfficialAccount, official_account_id)
            if official_row is None:
                return
            official_row.embedding_failures = (official_row.embedding_failures or 0) + 1
            official_row.embedding_last_attempt_at = datetime.now(UTC)
            session.flush()

    async def _analyze_after_persist(
        self, job: MediaJob, content: bytes, mime_type: str, content_sha256: str
    ) -> MediaAnalyzedEvent | None:
        if mime_type in ALLOWED_IMAGE_CONTENT_TYPES:
            return await self._analyze_image(job, content, mime_type, content_sha256)
        if mime_type in ALLOWED_VIDEO_CONTENT_TYPES:
            return await self._analyze_video(job, content, mime_type, content_sha256)
        self.log.info(
            "fingerprint_deferred",
            item_id=str(job.item_id),
            mime_type=mime_type,
            declared_type=job.media_type.value,
            platform_media_id=job.platform_media_id,
        )
        return None

    def _resolve_ocr_engine(self) -> OcrEngine | None:
        if not self._settings.media_ocr_enabled:
            return None
        return self._ocr_engine or get_ocr_engine(self._settings)

    def _resolve_frame_extractor(self) -> FrameExtractor:
        if self._frame_extractor is not None:
            return self._frame_extractor
        return FfmpegFrameExtractor(
            scene_threshold=self._settings.media_keyframe_scene_threshold,
            min_gap_seconds=self._settings.media_keyframe_min_gap_seconds,
            max_frames=self._settings.media_keyframe_max_frames,
            timeout_seconds=self._settings.media_keyframe_timeout_seconds,
        )

    @staticmethod
    def _recognize(ocr_engine: OcrEngine | None, content: bytes) -> tuple[str | None, bool]:
        if ocr_engine is None:
            return None, False
        try:
            return ocr_engine.recognize(content) or None, False
        except Exception:
            return None, True

    def _hash_embed_ocr(
        self, content: bytes, embedder: MediaEmbedder, ocr_engine: OcrEngine | None
    ) -> tuple[str, str, list[float], str | None, bool]:
        phash_value, dhash_value, embedding = self._hash_and_embed(content, embedder)
        ocr_text, ocr_failed = self._recognize(ocr_engine, content)
        return phash_value, dhash_value, embedding, ocr_text, ocr_failed

    def _write_ocr_segment(self, content_sha256: str, text: str) -> None:
        self._storage.put_bytes(
            self._storage.media_bucket,
            _ocr_segment_key(content_sha256),
            text.encode("utf-8"),
            content_type="text/plain; charset=utf-8",
        )

    def _read_ocr_segment(self, content_sha256: str) -> str | None:
        try:
            raw = self._storage.get_bytes(self._storage.media_bucket, _ocr_segment_key(content_sha256))
        except MissingObjectError:
            return None
        if not raw:
            return None
        text = raw.decode("utf-8", errors="ignore")
        return text if text else None

    def _load_ocr_index(self, item_id: uuid.UUID) -> list[str] | None:
        """Load the per-item segment index, or None when absent or corrupt.

        A missing object is silently absent. Parse failures (invalid
        UTF-8, invalid JSON, a non-list payload, or non-string entries)
        log ``ocr_index_corrupt`` and return None so the caller reseeds
        from the item's own rows instead of wedging every later job for
        the item. Other storage errors propagate.
        """

        try:
            raw = self._storage.get_bytes(self._storage.media_bucket, _ocr_index_key(item_id))
        except MissingObjectError:
            return None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.log.warning("ocr_index_corrupt", item_id=str(item_id))
            return None
        if not isinstance(parsed, list) or not all(isinstance(entry, str) for entry in parsed):
            self.log.warning("ocr_index_corrupt", item_id=str(item_id))
            return None
        return list(dict.fromkeys(parsed))

    def _write_ocr_index(self, item_id: uuid.UUID, index: list[str]) -> None:
        """Persist the per-item segment index; failures propagate so the transaction rolls back."""

        self._storage.put_bytes(
            self._storage.media_bucket,
            _ocr_index_key(item_id),
            json.dumps(index).encode("utf-8"),
            content_type="application/json",
        )

    def _rebuild_ocr_aggregate(
        self,
        session: Session,
        item: Item,
        *,
        current_sha256: str | None = None,
    ) -> str:
        """Rebuild ``items.ocr_text`` from the per-item segment index and return the aggregate.

        The caller must hold the item row ``FOR UPDATE``. Every rebuild
        reconciles all candidate shas in a deterministic order: first
        the item's own media rows in ``first_seen_at``, ``id`` order
        whose segment object exists, then index-only (reposted) shas in
        index append order, then the current job's sha when not already
        included and its segment exists (written before this
        transaction). Reconciling own rows on every rebuild means a
        segment that appears late for an own row (for example written
        by a later repost job after this item's own OCR failed) joins
        the aggregate on the next rebuild instead of being lost forever.
        Candidate segment texts are fetched once each; a missing
        segment excludes its sha from the aggregate and from the
        rewritten index (an index sha whose segment was deleted is
        dropped, self-healing, with a warning), while non-missing
        storage errors propagate. The rewritten index is put before
        the transaction commits: if the transaction then rolls back,
        the next rebuild recomputes the same aggregate from the durable
        index and segments; if the index put itself fails, the
        exception rolls the transaction back for retry. The returned
        string is the persisted aggregate, truncated to the configured
        cap, for the event payload.
        """

        loaded_index = self._load_ocr_index(item.id) or []
        rows = session.execute(
            select(Media).where(Media.item_id == item.id).order_by(Media.first_seen_at, Media.id)
        ).scalars()
        candidates: list[str] = [row.content_sha256 for row in rows]
        candidates.extend(loaded_index)
        if current_sha256 is not None:
            candidates.append(current_sha256)
        indexed = set(loaded_index)
        final_index: list[str] = []
        segments: list[str] = []
        for segment_sha256 in dict.fromkeys(candidates):
            text = self._read_ocr_segment(segment_sha256)
            if text:
                final_index.append(segment_sha256)
                segments.append(text)
            elif segment_sha256 in indexed:
                self.log.warning(
                    "ocr_segment_missing",
                    item_id=str(item.id),
                    content_sha256=segment_sha256,
                )
            else:
                self.log.info(
                    "ocr_segment_missing",
                    item_id=str(item.id),
                    content_sha256=segment_sha256,
                )
        aggregate = "\n".join(segments)[: self._settings.media_ocr_max_chars]
        self._write_ocr_index(item.id, final_index)
        item.ocr_text = aggregate or None
        session.flush()
        return aggregate

    @staticmethod
    def _locked_items(session: Session, *item_ids: uuid.UUID) -> dict[uuid.UUID, Item]:
        """Lock the given items ``FOR UPDATE`` in sorted UUID-string order.

        Sorting by the string form gives every concurrent match
        transaction the same acquisition order, avoiding deadlock when
        a dedup hit must lock both the current and the owner item.
        """

        locked: dict[uuid.UUID, Item] = {}
        for item_id in sorted(set(item_ids), key=str):
            item = session.execute(select(Item).where(Item.id == item_id).with_for_update()).scalar_one_or_none()
            if item is None:
                raise PermanentMessageError(f"item {item_id} not found")
            locked[item_id] = item
        return locked

    def _rebuild_aggregates_for_match(
        self, session: Session, row: Media, current_item_id: uuid.UUID, content_sha256: str
    ) -> tuple[Item, str]:
        """Lock current and owner items, rebuild both aggregates, return the current item's.

        On a dedup hit the media row belongs to an owner item different
        from the current (reposting) item. Both items are locked in
        sorted order and both aggregates are rebuilt in this
        transaction: the current item's aggregate is returned for its
        ``media.analyzed`` event, and the owner's persisted
        ``items.ocr_text`` is updated now (search-visible) including
        any segment this job just wrote. Limitation: no
        ``media.analyzed`` event is published for the owner, so its
        OCR detections refresh only on its next media event or
        redelivery; only the current item is published by the caller.
        """

        item_ids = [current_item_id]
        if row.item_id is not None:
            item_ids.append(row.item_id)
        locked = self._locked_items(session, *item_ids)
        current_item = locked[current_item_id]
        aggregate = self._rebuild_ocr_aggregate(session, current_item, current_sha256=content_sha256)
        if row.item_id is not None and row.item_id != current_item_id:
            self._rebuild_ocr_aggregate(session, locked[row.item_id], current_sha256=content_sha256)
        return current_item, aggregate

    async def _analyze_image(
        self, job: MediaJob, content: bytes, mime_type: str, content_sha256: str
    ) -> MediaAnalyzedEvent | None:
        embedder = self._embedder or get_media_embedder(self._settings)
        ocr_engine = self._resolve_ocr_engine()
        try:
            phash_value, dhash_value, embedding, ocr_text, ocr_failed = await asyncio.to_thread(
                self._hash_embed_ocr, content, embedder, ocr_engine
            )
        except InvalidImageError:
            self.log.info(
                "fingerprint_invalid_image",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
            )
            return None
        if ocr_failed:
            self.log.info(
                "ocr_failed",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
            )
        if ocr_text:
            await asyncio.to_thread(self._write_ocr_segment, content_sha256, ocr_text)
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

    def _process_frames(
        self, frames: list[bytes], embedder: MediaEmbedder, ocr_engine: OcrEngine | None
    ) -> tuple[list[_FrameFingerprint], bool]:
        results: list[_FrameFingerprint] = []
        any_ocr_failed = False
        for index, frame in enumerate(frames):
            try:
                phash_value, dhash_value, embedding = self._hash_and_embed(frame, embedder)
            except InvalidImageError:
                continue
            ocr_text, ocr_failed = self._recognize(ocr_engine, frame)
            any_ocr_failed = any_ocr_failed or ocr_failed
            results.append(
                _FrameFingerprint(
                    index=index,
                    phash=phash_value,
                    dhash=dhash_value,
                    embedding=embedding,
                    ocr_text=ocr_text,
                )
            )
        return results, any_ocr_failed

    async def _analyze_video(
        self, job: MediaJob, content: bytes, mime_type: str, content_sha256: str
    ) -> MediaAnalyzedEvent | None:
        extractor = self._resolve_frame_extractor()
        try:
            frames = await asyncio.to_thread(extractor.extract, content)
        except Exception as error:
            self.log.info(
                "keyframes_failed",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
                error=str(error),
            )
            return None
        frames = frames[: max(0, self._settings.media_keyframe_max_frames)]
        if not frames:
            self.log.info(
                "keyframes_no_frames",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
            )
            return None
        embedder = self._embedder or get_media_embedder(self._settings)
        ocr_engine = self._resolve_ocr_engine()
        frame_results, any_ocr_failed = await asyncio.to_thread(self._process_frames, frames, embedder, ocr_engine)
        if any_ocr_failed:
            self.log.info(
                "ocr_failed",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
            )
        if not frame_results:
            self.log.info(
                "keyframes_no_frames",
                item_id=str(job.item_id),
                mime_type=mime_type,
                platform_media_id=job.platform_media_id,
            )
            return None
        segment = "\n".join(result.ocr_text for result in frame_results if result.ocr_text)
        if segment:
            await asyncio.to_thread(self._write_ocr_segment, content_sha256, segment)
        return await asyncio.to_thread(self._match_video_frames, job, content_sha256, frame_results)

    def _match_video_frames(
        self, job: MediaJob, content_sha256: str, frame_results: list[_FrameFingerprint]
    ) -> MediaAnalyzedEvent | None:
        with self._transaction() as session:
            row = self._media_by_sha(session, content_sha256, for_update=True)
            if row is None or job.item_id is None:
                return None
            anchor_item, aggregate = self._rebuild_aggregates_for_match(session, row, job.item_id, content_sha256)
            vip_links: list[MediaVipLink] = []
            repurposed: list[RepurposedMediaRef] = []
            for frame_result in frame_results:
                detached = Media(
                    id=uuid.uuid4(),
                    phash=frame_result.phash,
                    dhash=frame_result.dhash,
                    embedding=list(frame_result.embedding),
                )
                result = apply_frame_media_matches(
                    session,
                    media=detached,
                    item=anchor_item,
                    min_gap_hours=self._settings.repurposed_min_gap_hours,
                    source_media_id=row.id,
                    frame_index=frame_result.index,
                )
                vip_links.extend(result.vip_links)
                repurposed.extend(result.repurposed)
            best_links: dict[uuid.UUID, MediaVipLink] = {}
            for link in vip_links:
                current = best_links.get(link.vip_id)
                if current is None or link.match_confidence > current.match_confidence:
                    best_links[link.vip_id] = link
            seen_repurposed: set[tuple[uuid.UUID | None, uuid.UUID | None]] = set()
            unique_repurposed: list[RepurposedMediaRef] = []
            for ref in repurposed:
                key = (ref.earliest_media_id, ref.earliest_item_id)
                if key not in seen_repurposed:
                    seen_repurposed.add(key)
                    unique_repurposed.append(ref)
            return MediaAnalyzedEvent(
                item_id=anchor_item.id,
                vip_links=[best_links[vip_id] for vip_id in sorted(best_links, key=str)],
                repurposed=unique_repurposed,
                ocr_text=aggregate or None,
            )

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
            anchor_item, aggregate = self._rebuild_aggregates_for_match(session, row, job.item_id, content_sha256)
            result = apply_media_matches(
                session,
                media=row,
                item=anchor_item,
                min_gap_hours=self._settings.repurposed_min_gap_hours,
            )
            return MediaAnalyzedEvent(
                item_id=anchor_item.id,
                vip_links=result.vip_links,
                repurposed=result.repurposed,
                ocr_text=aggregate or None,
            )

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
            sentence_embedder=get_sentence_embedder(settings),
            ocr_engine=get_ocr_engine(settings) if settings.media_ocr_enabled else None,
            frame_extractor=FfmpegFrameExtractor(
                scene_threshold=settings.media_keyframe_scene_threshold,
                min_gap_seconds=settings.media_keyframe_min_gap_seconds,
                max_frames=settings.media_keyframe_max_frames,
                timeout_seconds=settings.media_keyframe_timeout_seconds,
            ),
        )
    async with broker_channel() as channel:
        topology = await declare_topology(channel)
        producer = Producer(channel)

        async def publish_media_analyzed(event: MediaAnalyzedEvent) -> None:
            await producer.publish_raw(
                MEDIA_ANALYZED,
                json.dumps(event.model_dump(mode="json", by_alias=True)).encode(),
            )

        async def publish_account_embedded(event: AccountEmbeddedEvent) -> None:
            await producer.publish(
                topology.accounts,
                ACCOUNT_EMBEDDED_ROUTING_KEY,
                event.model_dump(mode="json", by_alias=True),
            )

        active_service._publish_media_analyzed = publish_media_analyzed
        active_service._publish_account_embedded = publish_account_embedded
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
