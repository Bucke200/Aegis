"""Scheduler jobs for manual submissions."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from typing import cast

from sqlalchemy import and_, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.models.enums import SubmissionStatus
from aegis.common.models.submissions import Submission

SessionScopeFactory = Callable[[], AbstractContextManager[Session]]

EXPIRED_ERROR = "submission expired before processing"
STUCK_AFTER = timedelta(minutes=10)


def expire_stuck(
    *,
    session_scope_factory: SessionScopeFactory = session_scope,
    now: datetime | None = None,
) -> int:
    """Fail stale queued and fetched submissions and return the count.

    The ids of the failed submissions are logged, so an operator can see
    which rows the job ended without reading the table.
    """

    moment = now if now is not None else datetime.now(UTC)
    cutoff = moment - STUCK_AFTER
    with session_scope_factory() as session:
        stale = select(Submission.id).where(
            or_(
                and_(
                    Submission.status == SubmissionStatus.QUEUED,
                    Submission.created_at < cutoff,
                ),
                and_(
                    Submission.status == SubmissionStatus.FETCHED,
                    Submission.updated_at < cutoff,
                ),
            )
        )
        expired_ids = list(session.execute(stale).scalars())
        result = cast(
            CursorResult[object],
            session.execute(
                update(Submission)
                .where(
                    or_(
                        and_(
                            Submission.status == SubmissionStatus.QUEUED,
                            Submission.created_at < cutoff,
                        ),
                        and_(
                            Submission.status == SubmissionStatus.FETCHED,
                            Submission.updated_at < cutoff,
                        ),
                    )
                )
                .values(status=SubmissionStatus.FAILED, error=EXPIRED_ERROR)
            ),
        )
        expired = int(result.rowcount or 0)
    if expired:
        get_logger(__name__).info(
            "submissions_expired",
            count=expired,
            submission_ids=[str(submission_id) for submission_id in expired_ids],
        )
    return expired
