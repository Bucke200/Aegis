"""Process manual submissions from fetch through confirmed publishing."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.collectors.manual.extract import (
    Extraction,
    Extractor,
    Fetcher,
    default_item_type_for_url,
    get_extractor_for_url,
)
from aegis.collectors.manual.urls import dedup_key_for, host_of, is_blocked_host, profile_handle
from aegis.common.config import Settings, get_settings
from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.messaging import Producer, broker_channel
from aegis.common.models.collected import Account
from aegis.common.models.enums import DiscoveredVia, Source, SubmissionKind, SubmissionStatus
from aegis.common.models.submissions import Submission
from aegis.common.safe_fetch import BlockedDestinationError, FetchError, SafeFetcher
from aegis.common.schemas import Author, Collection, Content, ItemV1, load_item
from aegis.common.topology import ITEMS_RAW

SessionScopeFactory = Callable[[], AbstractContextManager[Session]]

BLOCKED_ERROR = "URL is not allowed"
FETCH_ERROR = "fetch failed"
PUBLISH_ERROR = "could not publish submission"
GENERIC_ERROR = "submission failed"

_TELEGRAM_HOSTS = frozenset({"t.me", "www.t.me", "telegram.me", "www.telegram.me"})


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


def _profile_hash(fields: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True, default=str).encode()).hexdigest()


class ManualSubmissionService:
    """Fetch, extract, and publish one queued manual submission."""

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
        text = snapshot.analyst_text.strip() if snapshot.analyst_text else ""
        if not text:
            return SubmissionStatus.NEEDS_TEXT
        if snapshot.kind is SubmissionKind.PROFILE:
            handle = profile_handle(snapshot.normalized_url)
            if not handle:
                return SubmissionStatus.NEEDS_TEXT
            extraction = Extraction(
                text=text,
                bio=text,
                author_platform_account_id=handle.lstrip("@"),
                handle=handle,
            )
            self._publish_profile(snapshot, extraction, snapshot.extractor or "analyst_text")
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
        analyst_text = snapshot.analyst_text.strip() if snapshot.analyst_text else None
        if is_blocked_host(host_of(snapshot.normalized_url)):
            if snapshot.kind is not SubmissionKind.PROFILE and analyst_text:
                published = await self._build_and_publish(
                    snapshot,
                    text=analyst_text,
                    extraction=None,
                    extractor_name="analyst_text",
                )
                return SubmissionStatus.PUBLISHED if published else SubmissionStatus.FAILED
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
            return await self._process_profile(snapshot, extractor, fetcher, analyst_text or "")

        extraction: Extraction | None = None
        fetch_failed = False
        try:
            extraction = await extractor.extract(snapshot.normalized_url, snapshot.kind, fetcher)
        except BlockedDestinationError:
            self._update(submission_id, status=SubmissionStatus.FAILED, error=BLOCKED_ERROR)
            return SubmissionStatus.FAILED
        except FetchError:
            fetch_failed = True
        if extraction is not None and extraction.http_status is not None and extraction.http_status >= 400:
            fetch_failed = True
        if not fetch_failed:
            self._update(
                submission_id,
                status=SubmissionStatus.FETCHED,
                extractor=extractor.name,
                error=None,
            )
        extracted_text = extraction.text.strip() if extraction is not None and extraction.text else ""
        text = analyst_text or extracted_text or None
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
        analyst_text: str,
    ) -> SubmissionStatus:
        extraction: Extraction | None = None
        fetch_failed = False
        try:
            extraction = await extractor.extract(snapshot.normalized_url, snapshot.kind, fetcher)
        except BlockedDestinationError:
            self._update(snapshot.submission_id, status=SubmissionStatus.FAILED, error=BLOCKED_ERROR)
            return SubmissionStatus.FAILED
        except FetchError:
            fetch_failed = True
        if extraction is not None and extraction.http_status is not None and extraction.http_status >= 400:
            fetch_failed = True
        if not fetch_failed and extraction is not None:
            self._update(
                snapshot.submission_id,
                status=SubmissionStatus.FETCHED,
                extractor=extractor.name,
                error=None,
            )
            handle = (
                extraction.author_platform_account_id or extraction.handle or profile_handle(snapshot.normalized_url)
            )
            if handle:
                self._publish_profile(snapshot, extraction, extractor.name)
                return SubmissionStatus.PUBLISHED
        if analyst_text:
            handle = profile_handle(snapshot.normalized_url)
            if handle:
                fallback = Extraction(
                    text=analyst_text,
                    bio=analyst_text,
                    author_platform_account_id=handle.lstrip("@"),
                    handle=handle,
                )
                self._publish_profile(snapshot, fallback, extractor.name)
                return SubmissionStatus.PUBLISHED
        self._update(
            snapshot.submission_id,
            status=SubmissionStatus.NEEDS_TEXT,
            extractor=extractor.name,
            error=None,
        )
        return SubmissionStatus.NEEDS_TEXT

    async def _build_and_publish(
        self,
        snapshot: _Snapshot,
        *,
        text: str,
        extraction: Extraction | None,
        extractor_name: str,
    ) -> bool:
        host = host_of(snapshot.normalized_url)
        platform_id, handle, display_name = self._author_identity(host, snapshot.normalized_url, extraction)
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
            "note": snapshot.note,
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
                bio=extraction.bio if extraction is not None else None,
                followers=extraction.followers if extraction is not None else None,
                following=extraction.following if extraction is not None else None,
                verified=extraction.verified if extraction is not None else None,
            ),
            content=Content(text=text),
            collection=Collection(connector="manual", connector_version="1"),
            raw=raw,
        )
        validated = load_item(json.loads(item.model_dump_json()))
        dedup_key = snapshot.item_dedup_key or dedup_key_for(snapshot.normalized_url)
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

    def _publish_profile(self, snapshot: _Snapshot, extraction: Extraction, extractor_name: str) -> None:
        host = host_of(snapshot.normalized_url)
        raw_handle = (
            extraction.handle or extraction.author_platform_account_id or profile_handle(snapshot.normalized_url) or ""
        )
        platform_id = raw_handle.lstrip("@")
        if host in _TELEGRAM_HOSTS or host in {"github.com", "www.github.com", "gist.github.com"}:
            platform_id = platform_id.lower()
        handle = f"@{platform_id}" if host in _TELEGRAM_HOSTS else raw_handle.lstrip("@")
        display_name = extraction.display_name
        bio = extraction.bio or extraction.text
        with self._session_scope_factory() as session:
            account = session.execute(
                select(Account).where(Account.source == Source.MANUAL).where(Account.platform_account_id == platform_id)
            ).scalar_one_or_none()
            merged: dict[str, Any] = {
                "handle": handle,
                "display_name": display_name,
                "bio": bio,
                "followers": extraction.followers,
                "following": extraction.following,
                "verified": extraction.verified,
                "self_labels": [],
            }
            if account is None:
                account = Account(
                    source=Source.MANUAL,
                    platform_account_id=platform_id,
                    handle=handle,
                    display_name=display_name,
                    bio=bio,
                    created_at_platform=extraction.posted_at,
                    followers=extraction.followers,
                    following=extraction.following,
                    verified=extraction.verified,
                    self_labels=[],
                    discovered_via=DiscoveredVia.MANUAL_PROFILE,
                    profile_hash=_profile_hash(merged),
                )
                session.add(account)
            else:
                if display_name is not None:
                    account.display_name = display_name
                if bio is not None:
                    account.bio = bio
                if extraction.followers is not None:
                    account.followers = extraction.followers
                if extraction.following is not None:
                    account.following = extraction.following
                if extraction.verified is not None:
                    account.verified = extraction.verified
                if extraction.posted_at is not None:
                    account.created_at_platform = extraction.posted_at
                account.handle = handle
                account.discovered_via = DiscoveredVia.MANUAL_PROFILE
                account.profile_hash = _profile_hash(
                    {
                        "handle": account.handle,
                        "display_name": account.display_name,
                        "bio": account.bio,
                        "followers": account.followers,
                        "following": account.following,
                        "verified": account.verified,
                        "self_labels": list(account.self_labels or []),
                    }
                )
            session.flush()
            row = session.get(Submission, snapshot.submission_id)
            if row is not None:
                row.status = SubmissionStatus.PUBLISHED
                row.extractor = extractor_name
                row.error = None
                row.account_id = account.id
            session.flush()

    @staticmethod
    def _author_identity(
        host: str,
        normalized_url: str,
        extraction: Extraction | None,
    ) -> tuple[str, str, str | None]:
        platform_id: str | None = extraction.author_platform_account_id if extraction is not None else None
        handle: str | None = extraction.handle if extraction is not None else None
        display_name = extraction.display_name if extraction is not None else None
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
            )

    def _update(self, submission_id: uuid.UUID, **fields: Any) -> None:
        with self._session_scope_factory() as session:
            row = session.get(Submission, submission_id)
            if row is None:
                return
            for key, value in fields.items():
                setattr(row, key, value)
            session.flush()
