"""Mark sources stale when their last successful poll is too old."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from aegis.collectors.base import SessionScopeFactory, stale_after_for
from aegis.common.config import Settings, get_settings
from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.models.collected import ConnectorCursor, SourceHealth
from aegis.common.models.enums import SourceHealthStatus


def mark_stale_sources(
    *,
    session_scope_factory: SessionScopeFactory = session_scope,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> int:
    """Flip aged sources to ``stale``, preserving ``auth_failed`` rows."""

    resolved_settings = settings if settings is not None else get_settings()
    moment = now if now is not None else datetime.now(UTC)
    marked = 0
    with session_scope_factory() as session:
        cursors = list(session.execute(select(ConnectorCursor)).scalars())
        for cursor in cursors:
            if cursor.last_success_at is None:
                continue
            window = cursor.stale_after_seconds or stale_after_for(resolved_settings, cursor.source)
            if cursor.last_success_at >= moment - timedelta(seconds=window):
                continue
            health = session.get(SourceHealth, cursor.source)
            if health is not None and health.status is SourceHealthStatus.AUTH_FAILED:
                continue
            if health is None:
                health = SourceHealth(
                    source=cursor.source,
                    status=SourceHealthStatus.STALE,
                    consecutive_failures=0,
                    checked_at=moment,
                )
                session.add(health)
            else:
                health.status = SourceHealthStatus.STALE
                health.checked_at = moment
            session.flush()
            marked += 1
    if marked:
        get_logger("collectors.staleness").info("sources_marked_stale", count=marked)
    return marked
