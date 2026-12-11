"""Delivery loop: claim due alert deliveries, send them, and retry failures.

Claiming runs in a short transaction that marks each row ``sending`` with an
explicit ``updated_at`` claim timestamp and commits, releasing the row locks
before any provider call. Sending happens outside a transaction, and each
delivery is then marked sent or failed in its own transaction.

A ``sending`` row whose ``updated_at`` is older than the 120 second lease is
treated as due again, so a worker that dies mid-send does not strand its
deliveries. The lease comfortably exceeds the maximum channel timeout (30
seconds). Delivery is at least once: if the process dies after a provider
accepts a message but before the mark-sent transaction commits, the row is
redelivered after the lease expires and the recipient may see a duplicate.

Reclaiming a stale ``sending`` row counts as an attempt. A row whose attempts
reach the configured maximum is marked failed instead of being reclaimed, so a
delivery that keeps crashing before its send is bounded by the same attempt
budget as a delivery whose send keeps failing.

The lease is refreshed in a short transaction immediately before each
individual send, so a slow batch cannot have its remaining rows reclaimed by
another claimer while this worker is still working through them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import and_, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session, sessionmaker

from aegis.alerting.channels import Channel, ChannelError
from aegis.alerting.render import render_alert
from aegis.common.config import get_settings
from aegis.common.db import get_session_factory
from aegis.common.logging import get_logger
from aegis.common.models.enums import AlertChannel, AlertDeliveryKind, AlertDeliveryStatus
from aegis.common.models.ops import Alert, AlertDelivery

POLL_SECONDS = 2.0
BATCH_SIZE = 10
BACKOFF_SECONDS = (30, 60, 120, 240, 480)
LEASE_SECONDS = 120
MAX_ERROR_LENGTH = 2000
STALE_SEND_ERROR = "delivery lease expired before the send completed"

_log = get_logger("alerting.delivery")

SessionFactory = Callable[[], Session]
Clock = Callable[[], datetime]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def claim_due_deliveries(
    session: Session,
    *,
    now: datetime,
    limit: int = BATCH_SIZE,
    max_attempts: int | None = None,
) -> list[AlertDelivery]:
    """Lock due deliveries for this transaction, skipping locked rows.

    Due means pending with no future ``next_attempt_at``, or ``sending``
    past its lease. Claimed rows are marked ``sending`` with ``updated_at``
    set to ``now`` so a later claimer can reclaim them after the lease.

    Reclaiming a stale ``sending`` row counts as an attempt: the attempt
    counter is incremented, and a row whose attempts reach ``max_attempts``
    is marked failed and left out of the claimed rows, so it is never sent
    again.
    """

    budget = max_attempts if max_attempts is not None else get_settings().alert_delivery_max_attempts
    cutoff = now - timedelta(seconds=LEASE_SECONDS)
    due_pending = and_(
        AlertDelivery.status == AlertDeliveryStatus.PENDING,
        or_(AlertDelivery.next_attempt_at.is_(None), AlertDelivery.next_attempt_at <= now),
    )
    stale_sending = and_(
        AlertDelivery.status == AlertDeliveryStatus.SENDING,
        or_(AlertDelivery.updated_at.is_(None), AlertDelivery.updated_at < cutoff),
    )
    statement = (
        select(AlertDelivery)
        .where(or_(due_pending, stale_sending))
        .order_by(AlertDelivery.attempts, AlertDelivery.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    claimed: list[AlertDelivery] = []
    changed = False
    for delivery in session.execute(statement).scalars():
        changed = True
        if delivery.status is AlertDeliveryStatus.SENDING:
            delivery.attempts += 1
            delivery.updated_at = now
            if delivery.attempts >= budget:
                delivery.status = AlertDeliveryStatus.FAILED
                delivery.next_attempt_at = None
                delivery.last_error = STALE_SEND_ERROR
                continue
        else:
            delivery.status = AlertDeliveryStatus.SENDING
            delivery.updated_at = now
        claimed.append(delivery)
    if changed:
        session.flush()
    return claimed


def claim_due_batch(
    session_factory: SessionFactory,
    *,
    now: datetime,
    limit: int = BATCH_SIZE,
    max_attempts: int | None = None,
) -> list[uuid.UUID]:
    """Claim a batch in its own short transaction and return the delivery ids."""

    session = session_factory()
    try:
        claimed = claim_due_deliveries(session, now=now, limit=limit, max_attempts=max_attempts)
        delivery_ids = [delivery.id for delivery in claimed]
        session.commit()
        return delivery_ids
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def refresh_lease(session_factory: SessionFactory, delivery_id: uuid.UUID, *, now: datetime) -> bool:
    """Extend the send lease of one claimed delivery in a short transaction.

    Returns whether the delivery is still claimed by this worker; a row that
    another worker has taken over is not sent.
    """

    session = session_factory()
    try:
        result = cast(
            CursorResult[Any],
            session.execute(
                update(AlertDelivery)
                .where(AlertDelivery.id == delivery_id)
                .where(AlertDelivery.status == AlertDeliveryStatus.SENDING)
                .values(updated_at=now)
            ),
        )
        session.commit()
        return result.rowcount > 0
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def previous_external_ref(session: Session, delivery: AlertDelivery) -> dict[str, Any] | None:
    """The reference updates thread onto for the same alert, channel, and recipient.

    The initial sent delivery is preferred so every update threads onto the
    root message; the returned reference carries ``thread_ts`` from the
    stored root timestamp when present, falling back to ``ts``.
    """

    if delivery.alert_id is None:
        return None
    statement = (
        select(AlertDelivery)
        .where(AlertDelivery.alert_id == delivery.alert_id)
        .where(AlertDelivery.channel == delivery.channel)
        .where(AlertDelivery.recipient == delivery.recipient)
        .where(AlertDelivery.id != delivery.id)
        .where(AlertDelivery.status == AlertDeliveryStatus.SENT)
        .where(AlertDelivery.external_ref.is_not(None))
        .order_by(AlertDelivery.id)
    )
    rows = list(session.execute(statement).scalars())
    if not rows:
        return None
    chosen = next((row for row in rows if row.kind is AlertDeliveryKind.INITIAL), rows[-1])
    reference = dict(chosen.external_ref) if isinstance(chosen.external_ref, dict) else None
    if reference is None:
        return None
    thread_ts = reference.get("thread_ts")
    if not isinstance(thread_ts, str) or not thread_ts:
        ts_value = reference.get("ts")
        if isinstance(ts_value, str) and ts_value:
            reference["thread_ts"] = ts_value
    return reference


def rendered_for(session: Session, delivery: AlertDelivery, *, dashboard_base_url: str) -> dict[str, Any]:
    """The stored render for a delivery, rendered from the alert only when absent."""

    if delivery.rendered:
        return dict(delivery.rendered)
    if delivery.alert_id is not None:
        alert = session.get(Alert, delivery.alert_id)
        if alert is not None and alert.incident_ids:
            return render_alert(session, alert.incident_ids[0], alert, dashboard_base_url=dashboard_base_url)
    return {}


def apply_failure(
    session: Session,
    delivery: AlertDelivery,
    error: str,
    *,
    now: datetime,
    max_attempts: int,
) -> None:
    """Record one failed attempt with backoff, or a terminal failure."""

    delivery.attempts += 1
    delivery.updated_at = now
    delivery.last_error = error[:MAX_ERROR_LENGTH]
    if delivery.attempts >= max_attempts:
        delivery.status = AlertDeliveryStatus.FAILED
        delivery.next_attempt_at = None
    else:
        delivery.status = AlertDeliveryStatus.PENDING
        index = min(delivery.attempts - 1, len(BACKOFF_SECONDS) - 1)
        delivery.next_attempt_at = now + timedelta(seconds=BACKOFF_SECONDS[index])
    session.flush()


def mark_sent(
    session: Session,
    delivery: AlertDelivery,
    reference: Mapping[str, Any],
    *,
    now: datetime,
) -> None:
    """Record a successful provider send on a claimed delivery."""

    delivery.status = AlertDeliveryStatus.SENT
    delivery.external_ref = dict(reference)
    delivery.sent_at = now
    delivery.updated_at = now
    delivery.last_error = None
    delivery.next_attempt_at = None
    session.flush()


async def process_delivery(
    session: Session,
    delivery: AlertDelivery,
    *,
    channels: Mapping[AlertChannel, Channel],
    now: datetime,
    dashboard_base_url: str,
) -> None:
    """Send one claimed delivery and mark it sent in the caller's transaction."""

    channel = channels.get(delivery.channel)
    if channel is None:
        raise ChannelError(f"unsupported channel {delivery.channel.value}")
    rendered = rendered_for(session, delivery, dashboard_base_url=dashboard_base_url)
    if delivery.kind is AlertDeliveryKind.UPDATE:
        reference = await channel.send_update(
            delivery,
            rendered,
            previous_external_ref=previous_external_ref(session, delivery),
        )
    else:
        reference = await channel.send(delivery, rendered)
    mark_sent(session, delivery, reference, now=now)


def _session_factory_from(session_or_factory: Session | SessionFactory) -> SessionFactory:
    if isinstance(session_or_factory, Session):
        factory: SessionFactory = sessionmaker(bind=session_or_factory.get_bind(), expire_on_commit=False)
        return factory
    return session_or_factory


def _prepared_delivery(
    session_factory: SessionFactory,
    delivery_id: uuid.UUID,
    *,
    dashboard_base_url: str,
) -> tuple[AlertDelivery, dict[str, Any], dict[str, Any] | None]:
    session = session_factory()
    try:
        row = session.get(AlertDelivery, delivery_id)
        if row is None:
            raise LookupError(f"alert delivery {delivery_id} not found")
        rendered = rendered_for(session, row, dashboard_base_url=dashboard_base_url)
        previous = previous_external_ref(session, row) if row.kind is AlertDeliveryKind.UPDATE else None
        transient = AlertDelivery(
            id=row.id,
            alert_id=row.alert_id,
            channel=row.channel,
            recipient=row.recipient,
            kind=row.kind,
            status=row.status,
            rendered=dict(row.rendered) if isinstance(row.rendered, dict) else row.rendered,
            external_ref=dict(row.external_ref) if isinstance(row.external_ref, dict) else row.external_ref,
        )
        return transient, rendered, previous
    finally:
        session.close()


def _mark_sent(
    session_factory: SessionFactory,
    delivery_id: uuid.UUID,
    reference: Mapping[str, Any],
    *,
    now: datetime,
) -> None:
    session = session_factory()
    try:
        row = session.get(AlertDelivery, delivery_id)
        if row is None:
            raise LookupError(f"alert delivery {delivery_id} not found")
        mark_sent(session, row, reference, now=now)
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _apply_failure(
    session_factory: SessionFactory,
    delivery_id: uuid.UUID,
    error: str,
    *,
    now: datetime,
    max_attempts: int,
) -> tuple[int, AlertDeliveryStatus] | None:
    session = session_factory()
    try:
        row = session.get(AlertDelivery, delivery_id)
        if row is None:
            return None
        apply_failure(session, row, error, now=now, max_attempts=max_attempts)
        outcome = (row.attempts, row.status)
        session.commit()
        return outcome
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


async def deliver_due(
    session_or_factory: Session | SessionFactory,
    *,
    channels: Mapping[AlertChannel, Channel],
    now: datetime,
    max_attempts: int,
    dashboard_base_url: str,
    limit: int = BATCH_SIZE,
    clock: Clock | None = None,
) -> int:
    """Claim, send, and record each due delivery in its own transaction.

    ``session_or_factory`` may be a session (only its bind is used) or a
    session factory; each phase opens fresh sessions from it. ``now`` is the
    claim time of the batch and ``clock`` supplies the completion time of
    each send (the wall clock by default); ``sent_at`` and the failure
    backoff are computed from that completion time. Return the number of
    deliveries claimed.
    """

    session_factory = _session_factory_from(session_or_factory)
    tick = clock if clock is not None else _utc_now
    claimed_ids = claim_due_batch(session_factory, now=now, limit=limit, max_attempts=max_attempts)
    for delivery_id in claimed_ids:
        transient: AlertDelivery | None = None
        try:
            if not refresh_lease(session_factory, delivery_id, now=tick()):
                _log.warning("alert_delivery_lease_lost", delivery_id=str(delivery_id))
                continue
            transient, rendered, previous = _prepared_delivery(
                session_factory, delivery_id, dashboard_base_url=dashboard_base_url
            )
            channel = channels.get(transient.channel)
            if channel is None:
                raise ChannelError(f"unsupported channel {transient.channel.value}")
            if transient.kind is AlertDeliveryKind.UPDATE:
                reference = await channel.send_update(
                    transient,
                    rendered,
                    previous_external_ref=previous,
                )
            else:
                reference = await channel.send(transient, rendered)
        except Exception as error:
            try:
                outcome = _apply_failure(
                    session_factory,
                    delivery_id,
                    f"{type(error).__name__}: {error}",
                    now=tick(),
                    max_attempts=max_attempts,
                )
            except Exception:
                _log.warning(
                    "alert_delivery_failure_record_failed",
                    delivery_id=str(delivery_id),
                    exc_info=True,
                )
                continue
            if outcome is not None:
                attempts, status = outcome
                _log.warning(
                    "alert_delivery_failed",
                    delivery_id=str(delivery_id),
                    channel=transient.channel.value if transient is not None else None,
                    attempts=attempts,
                    status=status.value,
                )
            continue
        try:
            _mark_sent(session_factory, delivery_id, reference, now=tick())
        except Exception:
            _log.warning(
                "alert_delivery_mark_sent_failed",
                delivery_id=str(delivery_id),
                exc_info=True,
            )
    return len(claimed_ids)


async def run_delivery_loop() -> None:
    """Claim, send, and retry due deliveries until cancelled."""

    settings = get_settings()
    from aegis.alerting.channels import build_channels

    channels = build_channels(settings)
    session_factory = get_session_factory()
    while True:
        try:
            await deliver_due(
                session_factory,
                channels=channels,
                now=datetime.now(UTC),
                max_attempts=settings.alert_delivery_max_attempts,
                dashboard_base_url=settings.dashboard_base_url,
            )
        except Exception:
            _log.warning("alert_delivery_loop_failed", exc_info=True)
        await asyncio.sleep(POLL_SECONDS)
