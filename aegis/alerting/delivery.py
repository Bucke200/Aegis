"""Delivery loop: claim due alert deliveries, send them, and retry failures."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from aegis.alerting.channels import Channel, ChannelError
from aegis.alerting.render import render_alert
from aegis.common.config import get_settings
from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.models.enums import AlertChannel, AlertDeliveryKind, AlertDeliveryStatus
from aegis.common.models.ops import Alert, AlertDelivery

POLL_SECONDS = 2.0
BATCH_SIZE = 10
BACKOFF_SECONDS = (30, 60, 120, 240, 480)
MAX_ERROR_LENGTH = 2000

_log = get_logger("alerting.delivery")


def claim_due_deliveries(session: Session, *, now: datetime, limit: int = BATCH_SIZE) -> list[AlertDelivery]:
    """Lock due pending deliveries for this transaction, skipping locked rows."""

    statement = (
        select(AlertDelivery)
        .where(AlertDelivery.status == AlertDeliveryStatus.PENDING)
        .where(or_(AlertDelivery.next_attempt_at.is_(None), AlertDelivery.next_attempt_at <= now))
        .order_by(AlertDelivery.attempts, AlertDelivery.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    return list(session.execute(statement).scalars())


def previous_external_ref(session: Session, delivery: AlertDelivery) -> dict[str, Any] | None:
    """The latest sent reference for the same alert, channel, and recipient."""

    if delivery.alert_id is None:
        return None
    statement = (
        select(AlertDelivery.external_ref)
        .where(AlertDelivery.alert_id == delivery.alert_id)
        .where(AlertDelivery.channel == delivery.channel)
        .where(AlertDelivery.recipient == delivery.recipient)
        .where(AlertDelivery.id != delivery.id)
        .where(AlertDelivery.status == AlertDeliveryStatus.SENT)
        .where(AlertDelivery.external_ref.is_not(None))
        .order_by(AlertDelivery.sent_at.desc(), AlertDelivery.id.desc())
        .limit(1)
    )
    reference = session.execute(statement).scalar_one_or_none()
    return dict(reference) if isinstance(reference, dict) else None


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
    delivery.last_error = error[:MAX_ERROR_LENGTH]
    if delivery.attempts >= max_attempts:
        delivery.status = AlertDeliveryStatus.FAILED
        delivery.next_attempt_at = None
    else:
        delivery.status = AlertDeliveryStatus.PENDING
        index = min(delivery.attempts - 1, len(BACKOFF_SECONDS) - 1)
        delivery.next_attempt_at = now + timedelta(seconds=BACKOFF_SECONDS[index])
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
    delivery.status = AlertDeliveryStatus.SENT
    delivery.external_ref = dict(reference)
    delivery.sent_at = now
    delivery.last_error = None
    delivery.next_attempt_at = None
    session.flush()


async def deliver_due(
    session: Session,
    *,
    channels: Mapping[AlertChannel, Channel],
    now: datetime,
    max_attempts: int,
    dashboard_base_url: str,
    limit: int = BATCH_SIZE,
) -> int:
    """Claim and send every due delivery in this transaction; return the count claimed."""

    claimed = claim_due_deliveries(session, now=now, limit=limit)
    for delivery in claimed:
        try:
            await process_delivery(
                session,
                delivery,
                channels=channels,
                now=now,
                dashboard_base_url=dashboard_base_url,
            )
        except Exception as error:
            apply_failure(
                session,
                delivery,
                f"{type(error).__name__}: {error}",
                now=now,
                max_attempts=max_attempts,
            )
            _log.warning(
                "alert_delivery_failed",
                delivery_id=str(delivery.id),
                channel=delivery.channel.value,
                attempts=delivery.attempts,
                status=delivery.status.value,
            )
    return len(claimed)


async def run_delivery_loop() -> None:
    """Claim, send, and retry due deliveries until cancelled."""

    settings = get_settings()
    from aegis.alerting.channels import build_channels

    channels = build_channels(settings)
    while True:
        try:
            with session_scope() as session:
                await deliver_due(
                    session,
                    channels=channels,
                    now=datetime.now(UTC),
                    max_attempts=settings.alert_delivery_max_attempts,
                    dashboard_base_url=settings.dashboard_base_url,
                )
        except Exception:
            _log.warning("alert_delivery_loop_failed", exc_info=True)
        await asyncio.sleep(POLL_SECONDS)
