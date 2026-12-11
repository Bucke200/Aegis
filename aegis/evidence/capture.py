"""Evidence capture service consuming ``evidence.capture``.

The browser never fetches through ``SafeFetcher``: browser egress is enforced
by the ``capture_net`` network and the Squid egress proxy (see
``aegis.evidence.browser``). Non-render fetches (item media and the account
avatar) go through ``SafeFetcher`` and, when ``capture_egress_proxy`` is
configured, through that proxy.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.db import get_session_factory
from aegis.common.events import CaptureRequest, IncidentChange, build_incident_event
from aegis.common.logging import configure_logging, get_logger
from aegis.common.messaging import MessageContext, PermanentMessageError, QueueConsumer, RetryPolicy, broker_channel
from aegis.common.models.collected import Account, AccountVipScore, Item
from aegis.common.models.enums import (
    CaptureStatus,
    CaptureTrigger,
    EvidenceKind,
    IncidentEventType,
    IncidentSubject,
)
from aegis.common.models.incidents import Incident, IncidentEvent
from aegis.common.models.ops import EvidenceCapture
from aegis.common.outbox import INCIDENT_UPDATED, enqueue
from aegis.common.safe_fetch import FetchResult, SafeFetcher
from aegis.common.storage import ObjectStorage
from aegis.common.topology import EVIDENCE_CAPTURE, declare_topology
from aegis.evidence.browser import PageCaptureResult, PageRenderer, PlaywrightRenderer
from aegis.evidence.store import store_artifact, write_manifest_version

PROFILE_URL_TEMPLATES: dict[str, str] = {
    "telegram": "https://t.me/{handle}",
    "github": "https://github.com/{handle}",
    "x": "https://x.com/{handle}",
}

_ERROR_LIMIT = 4000

MEDIA_URL_LIMIT = 20

ALLOWED_MEDIA_CONTENT_TYPES = frozenset(
    {"image/jpeg", "image/png", "image/gif", "image/webp", "video/mp4", "video/webm"}
)
ALLOWED_IMAGE_CONTENT_TYPES = frozenset({"image/jpeg", "image/png", "image/gif", "image/webp"})


def _truncate_error(text: str) -> str:
    return text[:_ERROR_LIMIT]


def canonical_json_bytes(value: Any) -> bytes:
    """Return canonical JSON bytes for a stored raw or snapshot artifact."""

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def profile_url_for_source(source: str | None, handle: str | None) -> str | None:
    """Return the per-source profile URL, or None for unknown sources and missing handles."""

    if source is None:
        return None
    template = PROFILE_URL_TEMPLATES.get(source.lower())
    if template is None:
        return None
    cleaned = (handle or "").strip().lstrip("@")
    if not cleaned:
        return None
    return template.format(handle=quote(cleaned, safe="-_.~"))


def media_urls_from_raw(raw: Mapping[str, Any] | None) -> list[tuple[str, str | None]]:
    """Extract ``(url, type hint)`` pairs tolerantly from ``items.raw["media"]``."""

    if raw is None:
        return []
    media = raw.get("media")
    if not isinstance(media, list):
        return []
    urls: list[tuple[str, str | None]] = []
    for entry in media:
        if isinstance(entry, str) and entry:
            urls.append((entry, None))
        elif isinstance(entry, Mapping):
            url_value = entry.get("url") or entry.get("src") or entry.get("source_url")
            if not isinstance(url_value, str) or not url_value:
                continue
            type_value = entry.get("type") or entry.get("media_type") or entry.get("kind")
            hint = type_value.lower() if isinstance(type_value, str) and type_value else None
            urls.append((url_value, hint))
    return urls


class MediaFetcher(Protocol):
    """The ``SafeFetcher`` surface the capture service depends on."""

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        accept: str | None = None,
        method: str = "GET",
        proxy: str | None = None,
    ) -> FetchResult: ...


class AvatarResolver(Protocol):
    """Resolves an account avatar URL from the DB account snapshot, when one exists."""

    async def resolve(self, account_snapshot: Mapping[str, Any] | None) -> str | None: ...


class SnapshotAvatarResolver:
    """Default resolver: reads an avatar URL field from the account snapshot if present."""

    async def resolve(self, account_snapshot: Mapping[str, Any] | None) -> str | None:
        if account_snapshot is None:
            return None
        for key in ("avatar_url", "avatar", "profile_image_url"):
            value = account_snapshot.get(key)
            if isinstance(value, str) and value:
                return value
        return None


@dataclass(frozen=True, slots=True)
class ArtifactToStore:
    """One artifact ready for the WP-07 evidence store."""

    kind: EvidenceKind
    data: bytes
    content_type: str


@dataclass(frozen=True, slots=True)
class CollectedCapture:
    """Artifacts and notes gathered for one capture request."""

    artifacts: list[ArtifactToStore]
    errors: list[str]
    source_url: str | None


@dataclass(frozen=True, slots=True)
class CaptureSourceData:
    """Plain DB snapshot needed to collect artifacts without holding a session."""

    subject_type: IncidentSubject
    item_url: str | None
    item_raw: Mapping[str, Any] | None
    account_snapshot: dict[str, Any] | None
    account_source: str | None
    account_handle: str | None


def _is_item_page(subject_type: IncidentSubject, trigger: CaptureTrigger) -> bool:
    return subject_type is IncidentSubject.ITEM or (
        subject_type is IncidentSubject.ACCOUNT and trigger is CaptureTrigger.ITEM_ATTACHED
    )


async def collect_artifacts(
    *,
    subject_type: IncidentSubject,
    trigger: CaptureTrigger,
    data: CaptureSourceData,
    renderer: PageRenderer,
    fetcher: MediaFetcher,
    avatar_resolver: AvatarResolver,
    media_max_bytes: int,
    html_max_bytes: int,
    fetcher_proxy: str | None,
    capture_deadline: float | None = None,
) -> CollectedCapture:
    """Collect the artifact matrix for one subject and trigger using injected fakes."""

    artifacts: list[ArtifactToStore] = []
    errors: list[str] = []
    source_url: str | None = None

    if _is_item_page(subject_type, trigger):
        source_url = data.item_url
        if data.item_raw is None:
            errors.append("item_raw_missing")
        else:
            artifacts.append(
                ArtifactToStore(EvidenceKind.RAW, canonical_json_bytes(dict(data.item_raw)), "application/json")
            )
        if data.item_url:
            page_url = await _collect_page(data.item_url, renderer, html_max_bytes, artifacts, errors)
            if page_url is not None:
                source_url = page_url
        else:
            errors.append("item_url_missing")
        all_media = media_urls_from_raw(data.item_raw)
        media_entries = all_media[:MEDIA_URL_LIMIT]
        if len(all_media) > MEDIA_URL_LIMIT:
            errors.append(f"media_truncated: {len(all_media) - MEDIA_URL_LIMIT} skipped")
        skipped_media = 0
        for media_url, type_hint in media_entries:
            if type_hint is not None and type_hint not in {"image", "video"}:
                continue
            if capture_deadline is not None and time.monotonic() >= capture_deadline:
                skipped_media += 1
                continue
            await _fetch_artifact(
                media_url,
                EvidenceKind.MEDIA,
                ALLOWED_MEDIA_CONTENT_TYPES,
                fetcher,
                media_max_bytes,
                fetcher_proxy,
                artifacts,
                errors,
                label="media",
            )
        if skipped_media:
            errors.append(f"media_skipped_deadline: {skipped_media}")
    else:
        profile_url = profile_url_for_source(data.account_source, data.account_handle)
        source_url = profile_url
        known_source = data.account_source is not None and data.account_source.lower() in PROFILE_URL_TEMPLATES
        if profile_url is not None:
            page_url = await _collect_page(profile_url, renderer, html_max_bytes, artifacts, errors)
            if page_url is not None:
                source_url = page_url
        elif known_source:
            errors.append("account_handle_missing")
        avatar_url = await avatar_resolver.resolve(data.account_snapshot)
        if avatar_url:
            if capture_deadline is not None and time.monotonic() >= capture_deadline:
                errors.append("avatar_skipped_deadline: 1")
            else:
                await _fetch_artifact(
                    avatar_url,
                    EvidenceKind.AVATAR,
                    ALLOWED_IMAGE_CONTENT_TYPES,
                    fetcher,
                    media_max_bytes,
                    fetcher_proxy,
                    artifacts,
                    errors,
                    label="avatar",
                )
        else:
            errors.append("avatar_unresolvable")

    if data.account_snapshot is not None:
        artifacts.append(
            ArtifactToStore(
                EvidenceKind.ACCOUNT_SNAPSHOT,
                canonical_json_bytes(data.account_snapshot),
                "application/json",
            )
        )
    else:
        errors.append("account_snapshot_missing")

    return CollectedCapture(artifacts=artifacts, errors=errors, source_url=source_url)


async def _collect_page(
    url: str,
    renderer: PageRenderer,
    html_max_bytes: int,
    artifacts: list[ArtifactToStore],
    errors: list[str],
) -> str | None:
    """Capture one page and store its screenshot and HTML artifacts.

    The renderer probes the page size after taking the screenshot, but that
    probe is best effort: page scripts can shadow ``outerHTML`` and a fake or
    replaced renderer can return anything. The byte check here is the
    authoritative cap. Oversized HTML is skipped with an ``html_too_large``
    note and the screenshot is retained.
    """

    try:
        result: PageCaptureResult = await renderer.capture_page(url)
    except Exception as exc:
        errors.append(f"page_capture_failed: {exc}")
        return None
    if result.screenshot:
        artifacts.append(ArtifactToStore(EvidenceKind.SCREENSHOT, result.screenshot, "image/png"))
    html_too_large = bool(getattr(result, "html_too_large", False))
    html_bytes = result.html.encode() if result.html is not None else None
    if html_too_large or html_bytes is None or len(html_bytes) > html_max_bytes:
        errors.append("html_too_large")
    else:
        artifacts.append(ArtifactToStore(EvidenceKind.HTML, html_bytes, "text/html"))
    return result.final_url or url


async def _fetch_artifact(
    url: str,
    kind: EvidenceKind,
    allowed_content_types: frozenset[str],
    fetcher: MediaFetcher,
    media_max_bytes: int,
    fetcher_proxy: str | None,
    artifacts: list[ArtifactToStore],
    errors: list[str],
    *,
    label: str,
) -> bool:
    try:
        fetched = await fetcher.fetch(url, max_bytes=media_max_bytes, proxy=fetcher_proxy)
    except Exception as exc:
        errors.append(f"{label}_fetch_failed: {url}: {exc}")
        return False
    if fetched.status >= 400:
        errors.append(f"{label}_fetch_failed: {url}: HTTP {fetched.status}")
        return False
    content_type = (fetched.content_type or "").split(";")[0].strip().lower()
    if content_type not in allowed_content_types:
        errors.append(f"{label}_type_not_allowed: {url}")
        return False
    artifacts.append(ArtifactToStore(kind, fetched.body, content_type))
    return True


def _iso_or_none(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def build_account_snapshot(session: Session, account: Account) -> dict[str, Any]:
    """Build the account snapshot JSON payload from the DB row, excluding embeddings."""

    vip_scores = (
        session.execute(
            select(AccountVipScore).where(AccountVipScore.account_id == account.id).order_by(AccountVipScore.vip_id)
        )
        .scalars()
        .all()
    )
    snapshot: dict[str, Any] = {
        "id": str(account.id),
        "source": account.source.value,
        "platform_account_id": account.platform_account_id,
        "handle": account.handle,
        "display_name": account.display_name,
        "bio": account.bio,
        "avatar_object_key": account.avatar_object_key,
        "avatar_phash": account.avatar_phash,
        "created_at_platform": _iso_or_none(account.created_at_platform),
        "followers": account.followers,
        "following": account.following,
        "verified": account.verified,
        "self_labels": list(account.self_labels or []),
        "discovered_via": account.discovered_via.value,
        "first_seen_at": _iso_or_none(account.first_seen_at),
        "profile_hash": account.profile_hash,
        "vip_scores": [
            {
                "vip_id": str(score.vip_id),
                "state": score.state.value,
                "prescreen_score": score.prescreen_score,
                "score": score.score,
                "components": score.components,
                "vip_config_version": score.vip_config_version,
                "scored_at": _iso_or_none(score.scored_at),
            }
            for score in vip_scores
        ],
    }
    raw_value = getattr(account, "raw", None)
    if isinstance(raw_value, Mapping):
        for key in ("avatar_url", "avatar", "profile_image_url"):
            value = raw_value.get(key)
            if isinstance(value, str) and value:
                snapshot["avatar_url"] = value
                break
    return snapshot


@dataclass(frozen=True, slots=True)
class _LoadedCapture:
    data: CaptureSourceData
    already_done: bool


def parse_capture_request(payload: Mapping[str, Any]) -> CaptureRequest:
    """Parse a schema v1 capture request payload."""

    request = CaptureRequest.model_validate(dict(payload))
    if request.schema_version != 1:
        raise ValueError(f"unsupported capture request schema {request.schema_version}")
    return request


def validate_capture_egress(settings: Settings, logger: Any = None) -> None:
    """Refuse direct capture egress unless it is explicitly allowed.

    Fail-closed in every environment: an empty ``capture_egress_proxy``
    raises ``SystemExit`` before any message is consumed, unless
    ``capture_allow_direct_egress`` is set, in which case a loud warning is
    logged and direct egress proceeds.
    """

    if settings.capture_egress_proxy.strip():
        return
    active_log = logger if logger is not None else get_logger(__name__)
    if settings.capture_allow_direct_egress:
        active_log.warning(
            "capture_direct_egress_allowed",
            environment=settings.environment,
        )
        return
    active_log.error(
        "capture_egress_not_configured",
        environment=settings.environment,
    )
    raise SystemExit(
        "capture egress proxy is not configured: set AEGIS_CAPTURE_EGRESS_PROXY "
        "or set AEGIS_CAPTURE_ALLOW_DIRECT_EGRESS=true to allow direct egress"
    )


def validate_capture_sandbox(settings: Settings, logger: Any = None) -> None:
    """Refuse a disabled Chromium sandbox in production.

    ``capture_chromium_sandbox`` defaults to on. Turning it off is
    allowed outside production (for example on CI runners that cannot
    create unprivileged user namespaces) with a loud warning, but
    production startup refuses it outright.
    """

    if settings.capture_chromium_sandbox:
        return
    active_log = logger if logger is not None else get_logger(__name__)
    if settings.is_production:
        active_log.error(
            "capture_chromium_sandbox_disabled_in_production",
            environment=settings.environment,
        )
        raise SystemExit(
            "the Chromium sandbox must stay enabled in production: set AEGIS_CAPTURE_CHROMIUM_SANDBOX=true"
        )
    active_log.warning(
        "chromium_sandbox_disabled",
        environment=settings.environment,
    )


def validate_capture_startup(settings: Settings, logger: Any = None) -> None:
    """Run every fail-closed capture startup check before consuming."""

    validate_capture_egress(settings, logger=logger)
    validate_capture_sandbox(settings, logger=logger)


class CaptureService:
    """Consumes capture requests and records evidence through the WP-07 store."""

    def __init__(
        self,
        *,
        renderer: PageRenderer,
        fetcher: MediaFetcher,
        storage: ObjectStorage,
        settings: Settings | None = None,
        avatar_resolver: AvatarResolver | None = None,
        session_factory: Callable[[], Session] | None = None,
        max_attempts: int = 5,
    ) -> None:
        self._renderer = renderer
        self._fetcher = fetcher
        self._storage = storage
        self._settings = settings if settings is not None else get_settings()
        self._avatar_resolver = avatar_resolver or SnapshotAvatarResolver()
        self._session_factory = session_factory or get_session_factory()
        self._max_attempts = max_attempts
        self.log = get_logger(__name__)

    async def handle(self, payload: dict[str, Any], context: MessageContext | None = None) -> None:
        """Handle one capture request; ack happens only after the final commit returns."""

        try:
            request = parse_capture_request(payload)
        except (ValidationError, ValueError) as error:
            raise PermanentMessageError(f"invalid capture request payload: {error}") from error
        attempt_number = context.attempts + 1 if context is not None else None
        capture_deadline = time.monotonic() + self._settings.capture_timeout_seconds
        loaded = await asyncio.to_thread(self._load_for_capture, request)
        if loaded.already_done:
            return
        collected = await collect_artifacts(
            subject_type=loaded.data.subject_type,
            trigger=request.trigger,
            data=loaded.data,
            renderer=self._renderer,
            fetcher=self._fetcher,
            avatar_resolver=self._avatar_resolver,
            media_max_bytes=self._settings.capture_media_max_bytes,
            html_max_bytes=self._settings.capture_html_max_bytes,
            fetcher_proxy=self._settings.capture_egress_proxy or None,
            capture_deadline=capture_deadline,
        )
        if not collected.artifacts:
            detail = "; ".join(collected.errors) or "no artifacts collected"
            raise RuntimeError(f"capture produced no artifacts: {detail}")
        status = CaptureStatus.PARTIAL if collected.errors else CaptureStatus.SUCCEEDED
        await asyncio.to_thread(self._persist_capture, request, collected, status, attempt_number)

    async def handle_exhausted(self, payload: dict[str, Any] | None, error: Exception) -> None:
        """Record a final failure after the queue retry policy is exhausted."""

        if payload is None:
            self.log.warning("capture_exhausted_without_payload", error=str(error))
            return
        try:
            request = parse_capture_request(payload)
        except (ValidationError, ValueError) as parse_error:
            self.log.warning("capture_exhausted_unparseable_payload", error=str(parse_error))
            return
        await asyncio.to_thread(self._record_failure, request, _truncate_error(str(error)))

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

    def _load_for_capture(self, request: CaptureRequest) -> _LoadedCapture:
        with self._transaction() as session:
            incident = session.get(Incident, request.incident_id)
            if incident is None:
                raise PermanentMessageError(f"incident {request.incident_id} not found")
            existing = session.execute(
                select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
            ).scalar_one_or_none()
            if existing is not None and existing.status in {CaptureStatus.SUCCEEDED, CaptureStatus.PARTIAL}:
                return _LoadedCapture(
                    data=CaptureSourceData(
                        subject_type=incident.subject_type,
                        item_url=None,
                        item_raw=None,
                        account_snapshot=None,
                        account_source=None,
                        account_handle=None,
                    ),
                    already_done=True,
                )

            subject_type = incident.subject_type
            item_attached = (
                subject_type is IncidentSubject.ACCOUNT
                and request.trigger is CaptureTrigger.ITEM_ATTACHED
                and request.item_id is not None
            )
            item_id: uuid.UUID | None = None
            if subject_type is IncidentSubject.ITEM:
                item_id = incident.item_id or request.item_id
            elif item_attached:
                item_id = request.item_id

            item = session.get(Item, item_id) if item_id is not None else None
            if _is_item_page(subject_type, request.trigger) and item is None:
                raise PermanentMessageError(f"item {item_id} not found for capture")

            account_id = incident.account_id or request.account_id
            if account_id is None and item is not None:
                account_id = item.account_id
            account = session.get(Account, account_id) if account_id is not None else None
            if subject_type is IncidentSubject.ACCOUNT and not item_attached and account is None:
                raise PermanentMessageError(f"account {account_id} not found for capture")

            snapshot = build_account_snapshot(session, account) if account is not None else None
            return _LoadedCapture(
                data=CaptureSourceData(
                    subject_type=subject_type,
                    item_url=item.url if item is not None else None,
                    item_raw=dict(item.raw or {}) if item is not None else None,
                    account_snapshot=snapshot,
                    account_source=account.source.value if account is not None else None,
                    account_handle=account.handle if account is not None else None,
                ),
                already_done=False,
            )

    def _persist_capture(
        self,
        request: CaptureRequest,
        collected: CollectedCapture,
        status: CaptureStatus,
        attempt_number: int | None,
    ) -> None:
        error_text = "; ".join(collected.errors) or None
        with self._transaction() as session:
            row = self._locked_capture_row(session, request)
            if row.status in {CaptureStatus.SUCCEEDED, CaptureStatus.PARTIAL}:
                return
            now = datetime.now(UTC)
            if attempt_number is not None:
                row.attempts = max(row.attempts, attempt_number)
            else:
                row.attempts += 1
            row.status = CaptureStatus.RUNNING
            row.started_at = now
            row.last_error = None
            session.flush()
            for artifact in collected.artifacts:
                store_artifact(
                    session,
                    self._storage,
                    request.incident_id,
                    artifact.kind,
                    artifact.data,
                    artifact.content_type,
                )
            manifest = write_manifest_version(
                session,
                self._storage,
                request.incident_id,
                collected.source_url,
                captured_at=now,
            )
            row.status = status
            row.manifest_version = manifest.version
            row.finished_at = now
            row.last_error = _truncate_error(error_text) if error_text else None

            session.add(
                IncidentEvent(
                    incident_id=request.incident_id,
                    actor_id=None,
                    event_type=IncidentEventType.CAPTURE_COMPLETED,
                    to_value={
                        "status": status.value,
                        "manifest_version": manifest.version,
                        "request_id": str(request.request_id),
                        "trigger": request.trigger.value,
                    },
                    reason=_truncate_error(error_text) if error_text else None,
                )
            )
            incident = session.get(Incident, request.incident_id)
            if incident is None:
                raise ValueError(f"incident {request.incident_id} not found")
            event = build_incident_event(session, incident, IncidentChange.CAPTURE)
            enqueue(session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))

    def _record_failure(self, request: CaptureRequest, error_text: str) -> None:
        with self._transaction() as session:
            incident = session.get(Incident, request.incident_id)
            if incident is None:
                self.log.warning(
                    "capture_failure_without_incident",
                    incident_id=str(request.incident_id),
                    request_id=str(request.request_id),
                )
                return
            row = self._locked_capture_row(session, request)
            if row.status is CaptureStatus.FAILED:
                self.log.warning(
                    "capture_failure_already_recorded",
                    incident_id=str(request.incident_id),
                    request_id=str(request.request_id),
                )
                return
            if row.status in {CaptureStatus.SUCCEEDED, CaptureStatus.PARTIAL}:
                return
            now = datetime.now(UTC)
            row.status = CaptureStatus.FAILED
            row.attempts = max(row.attempts, self._max_attempts)
            if row.started_at is None:
                row.started_at = now
            row.finished_at = now
            row.last_error = _truncate_error(error_text) or "capture failed"
            session.add(
                IncidentEvent(
                    incident_id=request.incident_id,
                    actor_id=None,
                    event_type=IncidentEventType.CAPTURE_FAILED,
                    to_value={
                        "status": CaptureStatus.FAILED.value,
                        "request_id": str(request.request_id),
                        "trigger": request.trigger.value,
                    },
                    reason=row.last_error,
                )
            )
            event = build_incident_event(session, incident, IncidentChange.CAPTURE)
            enqueue(session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))

    def _locked_capture_row(self, session: Session, request: CaptureRequest) -> EvidenceCapture:
        row = session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id).with_for_update()
        ).scalar_one_or_none()
        if row is not None:
            return row
        row = EvidenceCapture(
            incident_id=request.incident_id,
            request_id=request.request_id,
            trigger=request.trigger,
            status=CaptureStatus.QUEUED,
            attempts=0,
        )
        try:
            with session.begin_nested():
                session.add(row)
                session.flush()
        except IntegrityError:
            row = session.execute(
                select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id).with_for_update()
            ).scalar_one()
        return row


async def run_capture_worker(service: CaptureService | None = None, renderer: PageRenderer | None = None) -> None:
    """Consume ``evidence.capture`` with prefetch 1 until stopped."""

    configure_logging()
    log = get_logger("capture")
    settings = get_settings()
    validate_capture_startup(settings, logger=log)
    active_renderer: PageRenderer = renderer if renderer is not None else PlaywrightRenderer(settings)
    if isinstance(active_renderer, PlaywrightRenderer):
        await active_renderer.start()
    active_service = service
    if active_service is None:
        active_service = CaptureService(
            renderer=active_renderer,
            fetcher=SafeFetcher(settings),
            storage=ObjectStorage.from_settings(settings),
            settings=settings,
        )
    try:
        async with broker_channel() as channel:
            await declare_topology(channel)
            await channel.set_qos(prefetch_count=1)
            consumer = QueueConsumer(
                channel,
                EVIDENCE_CAPTURE,
                active_service.handle,
                retry_policy=RetryPolicy(max_attempts=5),
                pass_message_context=True,
                on_exhausted=active_service.handle_exhausted,
            )
            await consumer.start()
            log.info("capture_consumer_started")
            await asyncio.Event().wait()
    finally:
        await active_renderer.close()


def main() -> None:
    """Run the capture consumer."""

    asyncio.run(run_capture_worker())


if __name__ == "__main__":
    main()
