"""Scheduled source-removed checks for high-severity incidents.

Checks run through ``SafeFetcher`` only. Only a 404/410 response, or a
platform tombstone page, classifies as removed: bot walls and other error
statuses read as present so a false positive never marks evidence's source
gone, and network failures stay ``unknown`` with bounded retries. Blocked
destinations and incidents with no derivable URL are terminal unknowns
(attempts exhausted) so the five-minute poll does not revisit them. Evidence
artifacts themselves are never touched.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.db import session_scope
from aegis.common.events import IncidentChange, build_incident_event
from aegis.common.logging import get_logger
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    IncidentEventType,
    IncidentSubject,
    RemovalResult,
    RemovalStage,
    Severity,
)
from aegis.common.models.incidents import Incident, IncidentEvent
from aegis.common.models.ops import SourceRemovalCheck
from aegis.common.outbox import INCIDENT_UPDATED, enqueue
from aegis.common.safe_fetch import BlockedDestinationError, FetchError, FetchResult, SafeFetcher
from aegis.evidence.capture import profile_url_for_source

_log = get_logger("evidence.removal")

MAX_ATTEMPTS = 3
MAX_CHECKS_PER_RUN = 100
ELIGIBLE_SEVERITIES: tuple[Severity, ...] = (Severity.HIGH, Severity.CRITICAL)
STAGE_OFFSETS: dict[RemovalStage, timedelta] = {
    RemovalStage.ONE_HOUR: timedelta(hours=1),
    RemovalStage.ONE_DAY: timedelta(hours=24),
    RemovalStage.SEVEN_DAYS: timedelta(days=7),
}

_TELEGRAM_TOMBSTONES = ("content unavailable", "content is unavailable")


class RemovalFetcher(Protocol):
    """The ``SafeFetcher`` surface the removal checks depend on."""

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        accept: str | None = None,
        method: str = "GET",
        proxy: str | None = None,
    ) -> FetchResult: ...


@dataclass(frozen=True, slots=True)
class RemovalRunStats:
    seeded: int = 0
    checked: int = 0
    removed: int = 0
    present: int = 0
    unknown: int = 0


@dataclass(frozen=True, slots=True)
class _Candidate:
    incident_id: uuid.UUID
    stage: RemovalStage
    url: str | None


def _is_tombstone(url: str, body: bytes) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host not in {"t.me", "telegram.me", "www.t.me", "www.telegram.me"}:
        return False
    text = body.decode("utf-8", errors="ignore").lower()
    return any(phrase in text for phrase in _TELEGRAM_TOMBSTONES)


def classify_status(status: int, body: bytes, url: str) -> RemovalResult:
    """Classify one fetched response; only 404/410 and tombstones are removed."""

    if status in {404, 410}:
        return RemovalResult.REMOVED
    if status == 200 and _is_tombstone(url, body):
        return RemovalResult.REMOVED
    return RemovalResult.PRESENT


def seed_source_removal_checks(session: Session) -> int:
    """Insert any missing 1h/24h/7d stages for eligible incidents."""

    incidents = list(
        session.execute(
            select(Incident).where(
                Incident.severity.in_(ELIGIBLE_SEVERITIES),
                Incident.source_removed.is_(False),
            )
        )
        .scalars()
        .all()
    )
    seeded = 0
    for incident in incidents:
        existing = set(
            session.execute(
                select(SourceRemovalCheck.stage).where(SourceRemovalCheck.incident_id == incident.id)
            ).scalars()
        )
        created_at = incident.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        for stage, offset in STAGE_OFFSETS.items():
            if stage in existing:
                continue
            session.add(
                SourceRemovalCheck(
                    incident_id=incident.id,
                    stage=stage,
                    due_at=created_at + offset,
                    attempts=0,
                )
            )
            seeded += 1
    if seeded:
        session.flush()
    return seeded


def _source_url(session: Session, incident: Incident) -> str | None:
    if incident.subject_type is IncidentSubject.ITEM:
        if incident.item_id is None:
            return None
        item = session.get(Item, incident.item_id)
        return item.url if item is not None else None
    if incident.account_id is None:
        return None
    account = session.get(Account, incident.account_id)
    if account is None:
        return None
    return profile_url_for_source(account.source.value, account.handle)


def _load_candidates(
    session_scope_factory: Callable[[], AbstractContextManager[Session]], moment: datetime
) -> list[_Candidate]:
    with session_scope_factory() as session:
        rows = list(
            session.execute(
                select(SourceRemovalCheck, Incident)
                .join(Incident, Incident.id == SourceRemovalCheck.incident_id)
                .where(
                    SourceRemovalCheck.due_at <= moment,
                    SourceRemovalCheck.attempts < MAX_ATTEMPTS,
                    or_(
                        SourceRemovalCheck.result.is_(None),
                        SourceRemovalCheck.result == RemovalResult.UNKNOWN,
                    ),
                    Incident.severity.in_(ELIGIBLE_SEVERITIES),
                    Incident.source_removed.is_(False),
                )
                .order_by(SourceRemovalCheck.due_at, SourceRemovalCheck.incident_id, SourceRemovalCheck.stage)
                .limit(MAX_CHECKS_PER_RUN)
            )
        )
        candidates: list[_Candidate] = []
        for check, incident in rows:
            candidates.append(
                _Candidate(
                    incident_id=check.incident_id,
                    stage=check.stage,
                    url=_source_url(session, incident),
                )
            )
        return candidates


@dataclass(frozen=True, slots=True)
class _Probe:
    result: RemovalResult | None
    http_status: int | None
    outcome: str


async def _probe_url(fetcher: RemovalFetcher, url: str, max_bytes: int) -> _Probe:
    try:
        fetched = await fetcher.fetch(url, max_bytes=max_bytes)
    except BlockedDestinationError:
        _log.warning("source_removal_blocked", url=url)
        return _Probe(result=RemovalResult.UNKNOWN, http_status=None, outcome="blocked")
    except FetchError as exc:
        _log.warning("source_removal_fetch_failed", url=url, error=str(exc))
        return _Probe(result=RemovalResult.UNKNOWN, http_status=None, outcome="network")
    except Exception:
        _log.warning("source_removal_fetch_failed", url=url, exc_info=True)
        return _Probe(result=RemovalResult.UNKNOWN, http_status=None, outcome="network")
    return _Probe(
        result=classify_status(fetched.status, fetched.body, fetched.final_url or url),
        http_status=fetched.status,
        outcome="fetched",
    )


def _still_eligible(
    session_scope_factory: Callable[[], AbstractContextManager[Session]],
    candidate: _Candidate,
) -> bool:
    with session_scope_factory() as session:
        incident = session.get(Incident, candidate.incident_id)
        if incident is None or incident.source_removed:
            return False
        if incident.severity not in ELIGIBLE_SEVERITIES:
            return False
        row = session.get(SourceRemovalCheck, (candidate.incident_id, candidate.stage))
        if row is None:
            return False
        if row.result in {RemovalResult.PRESENT, RemovalResult.REMOVED}:
            return False
        return row.attempts < MAX_ATTEMPTS


def _record_outcome(
    session_scope_factory: Callable[[], AbstractContextManager[Session]],
    candidate: _Candidate,
    probe: _Probe,
    moment: datetime,
) -> str:
    with session_scope_factory() as session:
        row = session.get(SourceRemovalCheck, (candidate.incident_id, candidate.stage))
        incident = session.get(Incident, candidate.incident_id)
        if row is None or incident is None:
            return "skipped"
        if row.result in {RemovalResult.PRESENT, RemovalResult.REMOVED}:
            return "skipped"
        if incident.source_removed:
            return "skipped"
        row.checked_at = moment
        if probe.outcome in {"blocked", "no_url"}:
            row.result = RemovalResult.UNKNOWN
            row.http_status = None
            row.attempts = MAX_ATTEMPTS
            session.flush()
            return "unknown"
        row.attempts += 1
        row.http_status = probe.http_status
        if probe.result is RemovalResult.REMOVED:
            row.result = RemovalResult.REMOVED
            incident.source_removed = True
            if incident.item_id is not None:
                item = session.get(Item, incident.item_id)
                if item is not None and item.removed_at is None:
                    item.removed_at = moment
            session.add(
                IncidentEvent(
                    incident_id=incident.id,
                    actor_id=None,
                    event_type=IncidentEventType.SOURCE_REMOVED,
                    to_value={"stage": candidate.stage.value, "http_status": probe.http_status},
                )
            )
            event = build_incident_event(session, incident, IncidentChange.SOURCE_REMOVED)
            enqueue(session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))
            session.flush()
            return "removed"
        if probe.result is RemovalResult.PRESENT:
            row.result = RemovalResult.PRESENT
            session.flush()
            return "present"
        row.result = RemovalResult.UNKNOWN
        session.flush()
        return "unknown"


async def _process(
    candidates: list[_Candidate],
    *,
    fetcher: RemovalFetcher,
    max_bytes: int,
    session_scope_factory: Callable[[], AbstractContextManager[Session]],
    moment: datetime,
) -> RemovalRunStats:
    checked = removed = present = unknown = 0
    for candidate in candidates:
        if not _still_eligible(session_scope_factory, candidate):
            continue
        if candidate.url is None:
            _log.warning(
                "source_removal_no_url",
                incident_id=str(candidate.incident_id),
                stage=candidate.stage.value,
            )
            probe = _Probe(result=RemovalResult.UNKNOWN, http_status=None, outcome="no_url")
        else:
            probe = await _probe_url(fetcher, candidate.url, max_bytes)
        outcome = _record_outcome(session_scope_factory, candidate, probe, moment)
        if outcome == "skipped":
            continue
        checked += 1
        if outcome == "removed":
            removed += 1
        elif outcome == "present":
            present += 1
        else:
            unknown += 1
    return RemovalRunStats(checked=checked, removed=removed, present=present, unknown=unknown)


def run_checks(
    *,
    session_scope_factory: Callable[[], AbstractContextManager[Session]] = session_scope,
    fetcher: RemovalFetcher | None = None,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> RemovalRunStats:
    """Seed due stages and process every due source-removed check once."""

    resolved = settings if settings is not None else get_settings()
    moment = now if now is not None else datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    with session_scope_factory() as session:
        seeded = seed_source_removal_checks(session)
    candidates = _load_candidates(session_scope_factory, moment)
    active_fetcher: RemovalFetcher = fetcher if fetcher is not None else SafeFetcher(resolved)
    processed = asyncio.run(
        _process(
            candidates,
            fetcher=active_fetcher,
            max_bytes=resolved.fetch_max_bytes,
            session_scope_factory=session_scope_factory,
            moment=moment,
        )
    )
    return RemovalRunStats(
        seeded=seeded,
        checked=processed.checked,
        removed=processed.removed,
        present=processed.present,
        unknown=processed.unknown,
    )
