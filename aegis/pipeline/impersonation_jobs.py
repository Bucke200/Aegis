"""Scheduler jobs: pending-embedding timeout and lagging-config sweep.

``impersonation.pending_timeout`` (every minute) finalizes rows stuck in
``pending_embeddings`` past the configured timeout as ``partial`` with the
avatar/bio components at zero. ``impersonation.config_sweep`` (hourly)
recovers lost ``config.recompute`` events: VIPs whose score rows lag the
current ``vips.config_version``, whose scored/partial/stale rows predate
an official account's ``profile_refreshed_at`` (the official-refresh DLQ
recovery marker), or that have such rows while an official has never
been stamped, are recomputed inline under the per-VIP advisory lock,
publishing any embedding jobs that recompute enqueues.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from aegis.common.config import get_settings
from aegis.common.db import session_scope
from aegis.common.events import MediaJob
from aegis.common.messaging import Producer, broker_channel
from aegis.common.models.collected import AccountVipScore
from aegis.common.models.enums import ScoreState
from aegis.common.models.reference import VIP, OfficialAccount
from aegis.common.topology import MEDIA_ANALYZE
from aegis.detectors.impersonation.prescreen import note_profile_job_published
from aegis.pipeline.impersonation import batch_recompute_vip, finalize_row, vip_advisory_lock

PublishJob = Callable[[MediaJob], Awaitable[None]]


def _finalize_timed_out_in(session: Session, cutoff: datetime, resolved_now: datetime) -> int:
    rows = list(
        session.execute(
            select(AccountVipScore).where(
                AccountVipScore.state == ScoreState.PENDING_EMBEDDINGS,
                AccountVipScore.pending_since.is_not(None),
                AccountVipScore.pending_since < cutoff,
            )
        ).scalars()
    )
    count = 0
    for row in rows:
        finalize_row(session, row, partial=True, now=resolved_now)
        count += 1
    session.flush()
    return count


def finalize_timed_out_pending(
    *,
    now: datetime | None = None,
    timeout_minutes: int | None = None,
    session: Session | None = None,
) -> int:
    """Finalize stale pending rows as partial; returns the count finalized."""

    resolved_now = now if now is not None else datetime.now(UTC)
    resolved_timeout = (
        get_settings().impersonation_pending_timeout_minutes if timeout_minutes is None else timeout_minutes
    )
    cutoff = resolved_now - timedelta(minutes=resolved_timeout)
    if session is not None:
        return _finalize_timed_out_in(session, cutoff, resolved_now)
    with session_scope() as scoped:
        return _finalize_timed_out_in(scoped, cutoff, resolved_now)


def _lagging_vip_ids(session: Session) -> list[uuid.UUID]:
    """VIPs the sweep must recompute: version lag, official-fresher rows, or never-stamped officials.

    The official branch covers scored/partial/stale rows (a crashed
    batch leaves version-current STALE rows that keep their old
    ``scored_at``) whose official was refreshed after they were scored,
    plus any such row while an official has never been stamped
    (``profile_refreshed_at IS NULL``) — that VIP stays lagging until a
    successful official job stamps it and a recompute bumps scored_at.
    The version-lag branch has no state filter, so STALE rows are
    included there too.
    """

    official_fresher = (
        select(OfficialAccount.id)
        .where(
            OfficialAccount.vip_id == AccountVipScore.vip_id,
            AccountVipScore.state.in_([ScoreState.SCORED, ScoreState.PARTIAL, ScoreState.STALE]),
            or_(
                OfficialAccount.profile_refreshed_at.is_(None),
                and_(
                    AccountVipScore.scored_at.is_not(None),
                    AccountVipScore.scored_at < OfficialAccount.profile_refreshed_at,
                ),
            ),
        )
        .exists()
    )
    rows = session.execute(
        select(AccountVipScore.vip_id)
        .join(VIP, VIP.id == AccountVipScore.vip_id)
        .where(
            or_(
                AccountVipScore.vip_config_version.is_(None),
                AccountVipScore.vip_config_version < VIP.config_version,
                official_fresher,
            )
        )
        .distinct()
    ).scalars()
    return list(rows)


def _recompute_lagging_rows(vip_id: uuid.UUID) -> list[MediaJob]:
    with session_scope() as session:
        return batch_recompute_vip(session, vip_id)


def _note_published(job: MediaJob) -> None:
    if job.account_id is None:
        return
    with session_scope() as session:
        note_profile_job_published(session, job.account_id)


async def _publish_jobs(jobs: list[MediaJob], publish_job: PublishJob | None) -> None:
    """Publish jobs, marking each suspect enqueue only after its publish succeeds."""

    if not jobs:
        return
    if publish_job is not None:
        for job in jobs:
            await publish_job(job)
            await asyncio.to_thread(_note_published, job)
        return
    async with broker_channel() as channel:
        producer = Producer(channel)
        for job in jobs:
            await producer.publish_raw(
                MEDIA_ANALYZE,
                json.dumps(job.model_dump(mode="json", by_alias=True)).encode(),
            )
            await asyncio.to_thread(_note_published, job)


async def sweep_lagging_vips(
    *,
    publish_job: PublishJob | None = None,
) -> int:
    """Recompute version-lagging or official-fresher-than-rows VIPs; returns VIPs swept."""

    with session_scope() as session:
        vip_ids = _lagging_vip_ids(session)
    swept = 0
    for vip_id in vip_ids:
        lock_context = vip_advisory_lock(vip_id)
        with lock_context as acquired:
            if not acquired:
                continue
            jobs = await asyncio.to_thread(_recompute_lagging_rows, vip_id)
            await _publish_jobs(jobs, publish_job)
            swept += 1
    return swept
