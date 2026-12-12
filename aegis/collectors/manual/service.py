"""Process manual submissions from fetch through confirmed publishing."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from aegis.collectors.manual.extract import (
    Extraction,
    Extractor,
    Fetcher,
    default_item_type_for_url,
    get_extractor_for_url,
)
from aegis.collectors.manual.urls import (
    dedup_key_for,
    host_of,
    is_blocked_host,
    is_reserved_profile_url,
    profile_handle,
)
from aegis.common.config import Settings, get_settings
from aegis.common.db import session_scope
from aegis.common.events import MediaJob
from aegis.common.logging import get_logger
from aegis.common.messaging import Producer, broker_channel
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import DiscoveredVia, Source, SubmissionKind, SubmissionStatus
from aegis.common.models.submissions import Submission
from aegis.common.safe_fetch import BlockedDestinationError, FetchError, SafeFetcher
from aegis.common.schemas import Author, Collection, Content, ItemV1, load_item
from aegis.common.text import MAX_EXTRACTED_TEXT_CHARS, strip_control_chars
from aegis.common.topology import ITEMS_RAW, MEDIA_ANALYZE
from aegis.detectors.impersonation.prescreen import (
    PrescreenCacheEntry,
    alias_token_candidate_vip_ids,
    compute_profile_hash,
    note_profile_job_published,
    run_prescreen,
    store_prescreen_cache_entries,
)

SessionScopeFactory = Callable[[], AbstractContextManager[Session]]

BLOCKED_ERROR = "URL is not allowed"
FETCH_ERROR = "fetch failed"
PUBLISH_ERROR = "could not publish submission"
GENERIC_ERROR = "submission failed"
PROFILE_HANDLE_ERROR = "missing profile handle"


class MissingProfileHandleError(ValueError):
    """Raised when a profile submission has no derivable profile handle."""


def _sanitized(value: str | None) -> str | None:
    return strip_control_chars(value) if value is not None else None


def _final_host_blocked(extraction: Extraction | None) -> bool:
    """Return whether the address the fetch ended at is a blocked host.

    The fetch follows the redirects itself, so the address a submission
    ends at is only known once the fetch is done. The blocked host list
    is therefore applied at publication: the fetched content is
    discarded and never reaches an item or an account.
    """

    if extraction is None or not extraction.final_url:
        return False
    return is_blocked_host(host_of(extraction.final_url))


_TELEGRAM_HOSTS = frozenset({"t.me", "www.t.me", "telegram.me", "www.telegram.me"})


def _account_source_for(host: str) -> Source:
    """Return the account source for a submitted host.

    A Facebook profile names its account by a bare numeric id, which
    says nothing about the platform on its own, so the account is filed
    under the Facebook source. The other platforms name their accounts by
    a handle and keep the manual source.
    """

    if host == "facebook.com" or host.endswith(".facebook.com"):
        return Source.FACEBOOK
    return Source.MANUAL


def _fallback_author(host: str, platform_id: str | None = None) -> tuple[str, str]:
    """Return the platform id and the handle of an author nothing names."""

    resolved = platform_id or f"unknown:{host}"
    handle = f"@{resolved}" if host in _TELEGRAM_HOSTS else resolved
    return resolved, handle


class Publisher(Protocol):
    """The subset of ``Producer`` used to publish confirmed items."""

    async def publish_raw(
        self,
        queue_name: str,
        body: bytes,
        *,
        headers: dict[str, Any] | None = None,
        priority: int | None = None,
        expiration_seconds: int | None = None,
    ) -> None:
        """Publish ``body`` to ``queue_name`` and wait for the broker confirm."""


@dataclass(frozen=True, slots=True)
class _Snapshot:
    submission_id: uuid.UUID
    normalized_url: str
    kind: SubmissionKind
    analyst_text: str | None
    note: str | None
    extractor: str | None
    item_dedup_key: str | None
    status: SubmissionStatus
    vip_id: uuid.UUID | None = None


class ManualSubmissionService:
    """Fetch, extract, and publish one queued manual submission.

    A host that is blocked by the terms of service is never fetched, and
    the address a fetch ends at is checked against the same list before
    anything is published. The fetch follows the redirects itself, so a
    submission whose address redirects to a blocked host has been fetched
    by the time that address is known: the check keeps the fetched
    content out of the item and the account, it cannot keep the request
    from going out. Stopping that would need a redirect hook in the
    fetcher, which the fetcher does not have.
    """

    def __init__(
        self,
        *,
        session_scope_factory: SessionScopeFactory = session_scope,
        fetcher: Fetcher | None = None,
        producer: Publisher | None = None,
        settings: Settings | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._session_scope_factory = session_scope_factory
        self._fetcher = fetcher
        self._producer = producer
        self._settings = settings if settings is not None else get_settings()
        self._clock = clock
        self.log = get_logger(__name__)

    async def process_submission(self, submission_id: uuid.UUID) -> SubmissionStatus | None:
        """Process a queued submission to publication, needs_text, or failure."""

        try:
            return await self._process(submission_id)
        except Exception as exc:
            self.log.warning(
                "submission_processing_failed",
                submission_id=str(submission_id),
                error_type=type(exc).__name__,
            )
            try:
                self._update(submission_id, status=SubmissionStatus.FAILED, error=GENERIC_ERROR)
            except Exception:
                self.log.warning("submission_failure_record_failed", submission_id=str(submission_id))
            return SubmissionStatus.FAILED

    async def publish_submission_text(self, submission_id: uuid.UUID) -> SubmissionStatus | None:
        """Publish a needs_text submission from its stored analyst text, without refetching."""

        snapshot = self._load(submission_id)
        if snapshot is None or snapshot.status is not SubmissionStatus.NEEDS_TEXT:
            return snapshot.status if snapshot is not None else None
        snapshot = self._clean_snapshot(snapshot)
        text = snapshot.analyst_text.strip() if snapshot.analyst_text else ""
        if not text:
            return SubmissionStatus.NEEDS_TEXT
        if snapshot.kind is SubmissionKind.PROFILE:
            extraction = self._profile_extraction_from_text(snapshot, text)
            if extraction is None:
                self._update(submission_id, status=SubmissionStatus.FAILED, error=PROFILE_HANDLE_ERROR)
                raise MissingProfileHandleError(PROFILE_HANDLE_ERROR)
            await self._publish_profile(snapshot, extraction, snapshot.extractor or "analyst_text")
            return SubmissionStatus.PUBLISHED
        published = await self._build_and_publish(
            snapshot,
            text=text,
            extraction=None,
            extractor_name=snapshot.extractor or "analyst_text",
        )
        return SubmissionStatus.PUBLISHED if published else SubmissionStatus.FAILED

    async def _process(self, submission_id: uuid.UUID) -> SubmissionStatus | None:
        snapshot = self._load(submission_id)
        if snapshot is None or snapshot.status is not SubmissionStatus.QUEUED:
            return snapshot.status if snapshot is not None else None
        snapshot = self._clean_snapshot(snapshot)
        analyst_text = snapshot.analyst_text.strip() if snapshot.analyst_text else None
        if analyst_text:
            if snapshot.kind is SubmissionKind.PROFILE:
                profile_extraction = self._profile_extraction_from_text(snapshot, analyst_text)
                if profile_extraction is None:
                    self._update(
                        submission_id,
                        status=SubmissionStatus.FAILED,
                        extractor="analyst_text",
                        error=GENERIC_ERROR,
                    )
                    return SubmissionStatus.FAILED
                await self._publish_profile(snapshot, profile_extraction, "analyst_text")
                return SubmissionStatus.PUBLISHED
            published = await self._build_and_publish(
                snapshot,
                text=analyst_text,
                extraction=None,
                extractor_name="analyst_text",
            )
            return SubmissionStatus.PUBLISHED if published else SubmissionStatus.FAILED
        if is_blocked_host(host_of(snapshot.normalized_url)):
            if snapshot.kind is SubmissionKind.PROFILE and profile_handle(snapshot.normalized_url) is None:
                self._update(
                    submission_id,
                    status=SubmissionStatus.FAILED,
                    extractor=None,
                    error=GENERIC_ERROR,
                )
                return SubmissionStatus.FAILED
            self._update(
                submission_id,
                status=SubmissionStatus.NEEDS_TEXT,
                extractor=None,
                error=None,
            )
            return SubmissionStatus.NEEDS_TEXT

        extractor = get_extractor_for_url(snapshot.normalized_url)
        fetcher = self._fetcher if self._fetcher is not None else SafeFetcher(self._settings)
        if snapshot.kind is SubmissionKind.PROFILE:
            return await self._process_profile(snapshot, extractor, fetcher)

        extraction: Extraction | None = None
        try:
            extraction = await extractor.extract(snapshot.normalized_url, snapshot.kind, fetcher)
        except BlockedDestinationError:
            self._update(
                submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor.name,
                error=BLOCKED_ERROR,
            )
            return SubmissionStatus.FAILED
        except FetchError:
            self._update(
                submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor.name,
                error=FETCH_ERROR,
            )
            return SubmissionStatus.FAILED
        if extraction is not None and extraction.http_status is not None and extraction.http_status >= 400:
            self._update(
                submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor.name,
                error=FETCH_ERROR,
            )
            return SubmissionStatus.FAILED
        if _final_host_blocked(extraction):
            self._update(
                submission_id,
                status=SubmissionStatus.NEEDS_TEXT,
                extractor=extractor.name,
                error=None,
            )
            return SubmissionStatus.NEEDS_TEXT
        self._update(
            submission_id,
            status=SubmissionStatus.FETCHED,
            extractor=extractor.name,
            error=None,
        )
        extracted_text = extraction.text.strip() if extraction is not None and extraction.text else ""
        text = extracted_text or None
        if text:
            published = await self._build_and_publish(
                snapshot,
                text=text,
                extraction=extraction,
                extractor_name=extractor.name,
            )
            return SubmissionStatus.PUBLISHED if published else SubmissionStatus.FAILED
        self._update(
            submission_id,
            status=SubmissionStatus.NEEDS_TEXT,
            extractor=extractor.name,
            error=None,
        )
        return SubmissionStatus.NEEDS_TEXT

    async def _process_profile(
        self,
        snapshot: _Snapshot,
        extractor: Extractor,
        fetcher: Fetcher,
    ) -> SubmissionStatus:
        try:
            extraction = await extractor.extract(snapshot.normalized_url, snapshot.kind, fetcher)
        except BlockedDestinationError:
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor.name,
                error=BLOCKED_ERROR,
            )
            return SubmissionStatus.FAILED
        except FetchError:
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor.name,
                error=FETCH_ERROR,
            )
            return SubmissionStatus.FAILED
        if extraction is not None and extraction.http_status is not None and extraction.http_status >= 400:
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor.name,
                error=FETCH_ERROR,
            )
            return SubmissionStatus.FAILED
        if _final_host_blocked(extraction):
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.NEEDS_TEXT,
                extractor=extractor.name,
                error=None,
            )
            return SubmissionStatus.NEEDS_TEXT
        self._update(
            snapshot.submission_id,
            status=SubmissionStatus.FETCHED,
            extractor=extractor.name,
            error=None,
        )
        if extraction is not None:
            handle = (
                extraction.author_platform_account_id or extraction.handle or profile_handle(snapshot.normalized_url)
            )
            if handle:
                await self._publish_profile(snapshot, extraction, extractor.name)
                return SubmissionStatus.PUBLISHED
        self._update(
            snapshot.submission_id,
            status=SubmissionStatus.FAILED,
            extractor=extractor.name,
            error=GENERIC_ERROR,
        )
        return SubmissionStatus.FAILED

    def _clean_snapshot(self, snapshot: _Snapshot) -> _Snapshot:
        analyst_text = _sanitized(snapshot.analyst_text)
        note = _sanitized(snapshot.note)
        if analyst_text != snapshot.analyst_text or note != snapshot.note:
            self._update(snapshot.submission_id, analyst_text=analyst_text, note=note)
            return replace(snapshot, analyst_text=analyst_text, note=note)
        return snapshot

    @staticmethod
    def _profile_extraction_from_text(snapshot: _Snapshot, text: str) -> Extraction | None:
        handle = profile_handle(snapshot.normalized_url)
        if not handle:
            return None
        return Extraction(
            text=text,
            bio=text,
            author_platform_account_id=handle.lstrip("@"),
            handle=handle,
        )

    def _existing_item_exists(self, dedup_key: str) -> bool:
        with self._session_scope_factory() as session:
            return session.execute(select(Item.id).where(Item.dedup_key == dedup_key)).first() is not None

    async def _build_and_publish(
        self,
        snapshot: _Snapshot,
        *,
        text: str,
        extraction: Extraction | None,
        extractor_name: str,
    ) -> bool:
        """Publish the item, or link the submission to the item already stored.

        A submission whose URL names an item that is already stored links to
        that item instead of publishing a second one. An item the platform
        took down is kept as evidence, so a resubmission of that URL is
        published and linked to the item that was removed, and no new version
        of the item is written.
        """

        text = strip_control_chars(text)
        dedup_key = snapshot.item_dedup_key or dedup_key_for(snapshot.normalized_url)
        if self._existing_item_exists(dedup_key):
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.PUBLISHED,
                extractor=extractor_name,
                error=None,
                item_dedup_key=dedup_key,
            )
            return True
        host = host_of(snapshot.normalized_url)
        platform_id, handle, display_name = self._author_identity(host, snapshot.normalized_url, extraction)
        platform_id = _sanitized(platform_id) or ""
        handle = _sanitized(handle) or ""
        if not platform_id or not handle:
            fallback_id, fallback_handle = _fallback_author(host, platform_id or None)
            platform_id = platform_id or fallback_id
            handle = handle or fallback_handle
        display_name = _sanitized(display_name)
        bio = _sanitized(extraction.bio) if extraction is not None else None
        if bio is not None:
            bio = bio[:MAX_EXTRACTED_TEXT_CHARS]
        item_type = (
            extraction.item_type
            if extraction is not None and extraction.item_type is not None
            else default_item_type_for_url(snapshot.normalized_url)
        )
        raw = {
            "submission_id": str(snapshot.submission_id),
            "url": snapshot.normalized_url,
            "final_url": extraction.final_url
            if extraction is not None and extraction.final_url
            else snapshot.normalized_url,
            "http_status": extraction.http_status if extraction is not None else None,
            "extractor": extractor_name,
            "fetched_at": extraction.fetched_at.isoformat()
            if extraction is not None and extraction.fetched_at is not None
            else None,
            "note": _sanitized(snapshot.note),
        }
        item = ItemV1(
            source=Source.MANUAL,
            platform_item_id=snapshot.normalized_url,
            item_type=item_type,
            url=snapshot.normalized_url,
            posted_at=extraction.posted_at if extraction is not None else None,
            collected_at=self._clock(),
            author=Author(
                platform_account_id=platform_id,
                handle=handle,
                display_name=display_name,
                bio=bio,
                followers=extraction.followers if extraction is not None else None,
                following=extraction.following if extraction is not None else None,
                verified=extraction.verified if extraction is not None else None,
            ),
            content=Content(text=text),
            collection=Collection(connector="manual", connector_version="1"),
            raw=raw,
        )
        validated = load_item(json.loads(item.model_dump_json()))
        try:
            if self._producer is not None:
                await self._producer.publish_raw(
                    ITEMS_RAW,
                    validated.model_dump_json().encode(),
                    headers={"source": Source.MANUAL.value},
                )
            else:
                async with broker_channel() as channel:
                    await Producer(channel).publish_raw(
                        ITEMS_RAW,
                        validated.model_dump_json().encode(),
                        headers={"source": Source.MANUAL.value},
                    )
        except Exception as exc:
            self.log.warning(
                "submission_publish_failed",
                submission_id=str(snapshot.submission_id),
                error_type=type(exc).__name__,
            )
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.FAILED,
                extractor=extractor_name,
                error=PUBLISH_ERROR,
                item_dedup_key=dedup_key,
            )
            return False
        self._update(
            snapshot.submission_id,
            status=SubmissionStatus.PUBLISHED,
            extractor=extractor_name,
            error=None,
            item_dedup_key=dedup_key,
        )
        return True

    async def _publish_profile(self, snapshot: _Snapshot, extraction: Extraction, extractor_name: str) -> None:
        host = host_of(snapshot.normalized_url)
        raw_handle = _sanitized(
            extraction.handle or extraction.author_platform_account_id or profile_handle(snapshot.normalized_url)
        )
        raw_handle = raw_handle or ""
        platform_id = raw_handle.lstrip("@")
        if host in _TELEGRAM_HOSTS or host in {"github.com", "www.github.com", "gist.github.com"}:
            platform_id = platform_id.lower()
        if not platform_id:
            platform_id, handle = _fallback_author(host)
        elif host in _TELEGRAM_HOSTS:
            handle = f"@{platform_id}"
        else:
            handle = raw_handle.lstrip("@")
        display_name = _sanitized(extraction.display_name)
        bio = _sanitized(extraction.bio or extraction.text)
        if bio is not None:
            bio = bio[:MAX_EXTRACTED_TEXT_CHARS]
        proposed_hash = compute_profile_hash(
            handle=handle,
            display_name=display_name,
            bio=bio,
            avatar_url=_sanitized(extraction.avatar_url),
            self_labels=[],
        )
        insert_stmt = pg_insert(Account).values(
            id=uuid.uuid4(),
            source=_account_source_for(host),
            platform_account_id=platform_id,
            handle=handle,
            display_name=display_name,
            bio=bio,
            avatar_url=_sanitized(extraction.avatar_url),
            created_at_platform=extraction.posted_at,
            followers=extraction.followers,
            following=extraction.following,
            verified=extraction.verified,
            self_labels=[],
            discovered_via=DiscoveredVia.MANUAL_PROFILE,
            profile_hash=proposed_hash,
        )
        conflict_set: dict[str, Any] = {
            "handle": func.coalesce(func.nullif(Account.handle, ""), insert_stmt.excluded.handle),
        }
        if display_name:
            conflict_set["display_name"] = insert_stmt.excluded.display_name
        if bio:
            conflict_set["bio"] = insert_stmt.excluded.bio
        if extraction.avatar_url:
            conflict_set["avatar_url"] = insert_stmt.excluded.avatar_url
        if extraction.followers is not None:
            conflict_set["followers"] = insert_stmt.excluded.followers
        if extraction.following is not None:
            conflict_set["following"] = insert_stmt.excluded.following
        if extraction.verified is not None:
            conflict_set["verified"] = insert_stmt.excluded.verified
        if extraction.posted_at is not None:
            conflict_set["created_at_platform"] = insert_stmt.excluded.created_at_platform
        stmt = insert_stmt.on_conflict_do_update(
            index_elements=["source", "platform_account_id"],
            set_=conflict_set,
        ).returning(
            Account.id,
            Account.handle,
            Account.display_name,
            Account.bio,
            Account.followers,
            Account.following,
            Account.verified,
            Account.self_labels,
            Account.created_at_platform,
            Account.avatar_url,
        )
        account_profile_jobs: list[MediaJob] = []
        prescreen_cache_entries: tuple[PrescreenCacheEntry, ...] = ()
        with self._session_scope_factory() as session:
            (
                account_id,
                returned_handle,
                returned_display_name,
                returned_bio,
                _returned_followers,
                _returned_following,
                _returned_verified,
                returned_self_labels,
                _returned_created_at,
                returned_avatar_url,
            ) = session.execute(stmt).one()
            merged_hash = compute_profile_hash(
                handle=returned_handle,
                display_name=returned_display_name,
                bio=returned_bio,
                avatar_url=returned_avatar_url,
                self_labels=list(returned_self_labels or []),
            )
            session.execute(update(Account).where(Account.id == account_id).values(profile_hash=merged_hash))
            row = session.get(Submission, snapshot.submission_id)
            if row is not None:
                row.status = SubmissionStatus.PUBLISHED
                row.extractor = extractor_name
                row.error = None
                row.account_id = account_id
                row.updated_at = self._clock()
            session.flush()
            account_row = session.get(Account, account_id)
            if account_row is not None:
                account_row.profile_hash = merged_hash
                if snapshot.vip_id is not None:
                    candidate_vip_ids = [snapshot.vip_id]
                else:
                    candidate_vip_ids = alias_token_candidate_vip_ids(
                        session, handle=account_row.handle, display_name=account_row.display_name
                    )
                if candidate_vip_ids:
                    outcome = run_prescreen(session, account_row, candidate_vip_ids)
                    account_profile_jobs = outcome.jobs
                    prescreen_cache_entries = outcome.cache_entries
        store_prescreen_cache_entries(prescreen_cache_entries)
        for job in account_profile_jobs:
            body = job.model_dump_json(by_alias=True).encode()
            try:
                if self._producer is not None:
                    await self._producer.publish_raw(MEDIA_ANALYZE, body)
                else:
                    async with broker_channel() as channel:
                        await Producer(channel).publish_raw(MEDIA_ANALYZE, body)
            except Exception as exc:
                self.log.warning(
                    "account_profile_publish_failed",
                    account_id=str(job.account_id),
                    error_type=type(exc).__name__,
                )
                continue
            if job.account_id is not None:
                try:
                    with self._session_scope_factory() as session:
                        note_profile_job_published(session, job.account_id)
                except Exception as exc:
                    self.log.warning(
                        "account_profile_marker_failed",
                        account_id=str(job.account_id),
                        error_type=type(exc).__name__,
                    )

    @staticmethod
    def _author_identity(
        host: str,
        normalized_url: str,
        extraction: Extraction | None,
    ) -> tuple[str, str, str | None]:
        platform_id: str | None = extraction.author_platform_account_id if extraction is not None else None
        handle: str | None = extraction.handle if extraction is not None else None
        display_name = extraction.display_name if extraction is not None else None
        if is_reserved_profile_url(normalized_url):
            platform_id = None
            handle = None
        if not platform_id and not handle:
            path_handle = profile_handle(normalized_url)
            if path_handle:
                platform_id = path_handle.lstrip("@")
                handle = f"@{platform_id}" if host in _TELEGRAM_HOSTS else path_handle.lstrip("@")
            else:
                platform_id = f"unknown:{host}"
                handle = platform_id
        elif not platform_id:
            platform_id = (handle or "").lstrip("@")
        elif not handle:
            handle = f"@{platform_id}" if host in _TELEGRAM_HOSTS else platform_id
        if host in _TELEGRAM_HOSTS:
            platform_id = platform_id.lower()
            handle = f"@{platform_id}"
        elif host in {"github.com", "www.github.com", "gist.github.com"}:
            platform_id = platform_id.lower()
        resolved_id = platform_id or f"unknown:{host}"
        resolved_handle = handle or resolved_id
        return resolved_id, resolved_handle, display_name

    def _load(self, submission_id: uuid.UUID) -> _Snapshot | None:
        with self._session_scope_factory() as session:
            row = session.get(Submission, submission_id)
            if row is None:
                return None
            return _Snapshot(
                submission_id=row.id,
                normalized_url=row.normalized_url,
                kind=row.kind,
                analyst_text=row.analyst_text,
                note=row.note,
                extractor=row.extractor,
                item_dedup_key=row.item_dedup_key,
                status=row.status,
                vip_id=row.vip_id,
            )

    def _update(self, submission_id: uuid.UUID, **fields: Any) -> None:
        with self._session_scope_factory() as session:
            row = session.get(Submission, submission_id)
            if row is None:
                return
            for key, value in fields.items():
                setattr(row, key, value)
            row.updated_at = self._clock()
            session.flush()
