"""Mark sources stale when their last successful poll is too old.

Rows are locked cursor-then-health, matching the collector success path
(cursor touch commits before the healthy write). The flip to ``stale`` is a
conditional update guarded by ``status <> 'auth_failed'`` and the
``checked_at`` value read in the same transaction, so a concurrent health
transition (for example a fresh ``auth_failed``) wins the race and the
update simply affects zero rows.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult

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
        for snapshot in cursors:
            source = snapshot.source
            cursor = session.execute(
                select(ConnectorCursor)
                .where(ConnectorCursor.source == source)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one_or_none()
            if cursor is None or cursor.last_success_at is None:
                continue
            window = cursor.stale_after_seconds or stale_after_for(resolved_settings, cursor.source)
            if cursor.last_success_at >= moment - timedelta(seconds=window):
                continue
            health = session.execute(
                select(SourceHealth).where(SourceHealth.source == source).execution_options(populate_existing=True)
            ).scalar_one_or_none()
            if health is None:
                session.add(
                    SourceHealth(
                        source=source,
                        status=SourceHealthStatus.STALE,
                        consecutive_failures=0,
                        checked_at=moment,
                    )
                )
                session.flush()
                marked += 1
                continue
            result = cast(
                CursorResult[Any],
                session.execute(
                    update(SourceHealth)
                    .where(
                        SourceHealth.source == source,
                        SourceHealth.status != SourceHealthStatus.AUTH_FAILED,
                        SourceHealth.checked_at == health.checked_at,
                    )
                    .values(status=SourceHealthStatus.STALE, checked_at=moment)
                ),
            )
            if result.rowcount == 1:
                marked += 1
    if marked:
        get_logger("collectors.staleness").info("sources_marked_stale", count=marked)
    return marked
