"""Alert acknowledgement endpoints, including the Slack interactivity webhook."""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.alerting.ack import AlertNotFoundError, acknowledge_alert, verify_slack_signature
from aegis.alerting.channels.slack import SlackChannel
from aegis.alerting.render import render_alert
from aegis.api import schemas
from aegis.api.dependencies import require_role, scoped_vip_ids
from aegis.common.config import get_settings
from aegis.common.db import get_session
from aegis.common.logging import get_logger
from aegis.common.models.enums import AlertChannel, AlertDeliveryStatus, UserRole
from aegis.common.models.incidents import IncidentVip
from aegis.common.models.ops import Alert, AlertDelivery, User

router = APIRouter(prefix="/alerts", tags=["alerts"])

AnalystOrAbove = Depends(require_role(UserRole.ANALYST, UserRole.LEAD, UserRole.ADMIN))
_log = get_logger("aegis.alerts")


def get_slack_channel() -> SlackChannel:
    """Build the Slack channel used to rewrite acknowledged messages."""

    return SlackChannel(get_settings())


def alert_read(session: Session, alert: Alert) -> schemas.AlertRead:
    """An alert with its delivery states, for API responses."""

    deliveries = list(
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id == alert.id)
            .order_by(AlertDelivery.channel, AlertDelivery.id)
        ).scalars()
    )
    read = schemas.AlertRead.model_validate(alert)
    read.deliveries = [schemas.AlertDeliveryRead.model_validate(row) for row in deliveries]
    return read


def alert_visible(session: Session, user: User, alert: Alert) -> bool:
    """Whether the caller may see this alert under strict VIP scope."""

    scopes = scoped_vip_ids(session, user)
    if scopes is None:
        return True
    if alert.vip_id is not None and alert.vip_id in scopes:
        return True
    if not alert.incident_ids or not scopes:
        return False
    return (
        session.execute(
            select(IncidentVip.incident_id)
            .where(IncidentVip.incident_id.in_(alert.incident_ids))
            .where(IncidentVip.vip_id.in_(scopes))
        ).first()
        is not None
    )


def _visible_alert(session: Session, user: User, alert_id: uuid.UUID) -> Alert:
    alert = session.get(Alert, alert_id)
    if alert is None or not alert_visible(session, user, alert):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"alert {alert_id} not found")
    return alert


@router.post("/slack/interactions")
async def slack_interactions(
    request: Request,
    session: Session = Depends(get_session),
    channel: SlackChannel = Depends(get_slack_channel),
) -> dict[str, Any]:
    """Handle a Slack Acknowledge button press after verifying its signature."""

    raw_body = await request.body()
    settings = get_settings()
    verified = verify_slack_signature(
        signing_secret=settings.slack_signing_secret.get_secret_value(),
        timestamp=request.headers.get("X-Slack-Request-Timestamp"),
        signature=request.headers.get("X-Slack-Signature"),
        raw_body=raw_body,
    )
    if not verified:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid Slack signature")
    payload = _slack_payload(raw_body)
    actions = payload.get("actions")
    if not isinstance(actions, list) or not actions:
        return {"ok": True}
    action = actions[0] if isinstance(actions[0], dict) else {}
    if action.get("action_id") != "ack":
        return {"ok": True}
    try:
        alert_id = uuid.UUID(str(action.get("value")))
    except (TypeError, ValueError) as error:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid alert id in Slack payload") from error

    slack_user_id = _slack_user_id(payload)
    mapped_user = None
    if slack_user_id is not None:
        mapped_user = session.execute(
            select(User).where(User.slack_user_id == slack_user_id).where(User.is_active.is_(True))
        ).scalar_one_or_none()
    actor_id = mapped_user.id if mapped_user is not None else None
    try:
        alert = acknowledge_alert(
            session,
            alert_id,
            actor_id,
            source="slack",
            slack_user_id=slack_user_id,
        )
    except AlertNotFoundError as error:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(error)) from error
    session.commit()
    await _update_slack_message(
        session,
        channel,
        alert,
        payload=payload,
        mapped_user=mapped_user,
        slack_user_id=slack_user_id,
    )
    return {"ok": True}


def _slack_payload(raw_body: bytes) -> dict[str, Any]:
    try:
        text = raw_body.decode()
    except UnicodeDecodeError as error:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid Slack payload") from error
    form_values = parse_qs(text)
    payload_values = form_values.get("payload")
    candidate = payload_values[0] if payload_values else text
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError as error:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid Slack payload") from error
    if not isinstance(parsed, dict):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid Slack payload")
    return parsed


def _slack_user_id(payload: dict[str, Any]) -> str | None:
    user = payload.get("user")
    if isinstance(user, dict):
        value = user.get("id")
        if isinstance(value, str) and value:
            return value
    return None


def _slack_message_target(payload: dict[str, Any]) -> tuple[str | None, str | None]:
    container = payload.get("container")
    if isinstance(container, dict):
        channel_id = container.get("channel_id")
        message_ts = container.get("message_ts")
        if isinstance(channel_id, str) and isinstance(message_ts, str):
            return channel_id, message_ts
    message = payload.get("message")
    if isinstance(message, dict):
        channel_value = message.get("channel")
        ts_value = message.get("ts")
        if isinstance(channel_value, str) and isinstance(ts_value, str):
            return channel_value, ts_value
    channel_id = payload.get("channel_id")
    if isinstance(channel_id, str):
        ts_value = payload.get("message_ts")
        return channel_id, ts_value if isinstance(ts_value, str) else None
    return None, None


def _stored_rendered(session: Session, alert: Alert) -> dict[str, Any]:
    delivery = (
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id == alert.id)
            .where(AlertDelivery.channel == AlertChannel.SLACK)
            .where(AlertDelivery.rendered.is_not(None))
            .order_by(AlertDelivery.sent_at.desc(), AlertDelivery.id.desc())
        )
        .scalars()
        .first()
    )
    if delivery is not None and isinstance(delivery.rendered, dict) and delivery.rendered:
        return dict(delivery.rendered)
    if alert.incident_ids:
        return render_alert(
            session,
            alert.incident_ids[0],
            alert,
            dashboard_base_url=get_settings().dashboard_base_url,
        )
    return {"title": "Aegis alert"}


def _sent_slack_reference(session: Session, alert: Alert) -> tuple[str | None, str | None]:
    delivery = (
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id == alert.id)
            .where(AlertDelivery.channel == AlertChannel.SLACK)
            .where(AlertDelivery.status == AlertDeliveryStatus.SENT)
            .where(AlertDelivery.external_ref.is_not(None))
            .order_by(AlertDelivery.sent_at.desc(), AlertDelivery.id.desc())
        )
        .scalars()
        .first()
    )
    if delivery is None or not isinstance(delivery.external_ref, dict):
        return None, None
    channel_value = delivery.external_ref.get("channel")
    ts_value = delivery.external_ref.get("ts")
    return (
        channel_value if isinstance(channel_value, str) else None,
        ts_value if isinstance(ts_value, str) else None,
    )


async def _update_slack_message(
    session: Session,
    channel: SlackChannel,
    alert: Alert,
    *,
    payload: dict[str, Any],
    mapped_user: User | None,
    slack_user_id: str | None,
) -> None:
    try:
        channel_id, message_ts = _slack_message_target(payload)
        if channel_id is None or message_ts is None:
            channel_id, message_ts = _sent_slack_reference(session, alert)
        if channel_id is None or message_ts is None:
            return
        if mapped_user is not None:
            label = mapped_user.display_name or mapped_user.email
        elif slack_user_id is not None:
            label = f"Slack user {slack_user_id}"
        else:
            label = "unknown user"
        await channel.update_acknowledged(
            channel=channel_id,
            ts=message_ts,
            rendered=_stored_rendered(session, alert),
            acknowledged_by=label,
        )
    except Exception:
        _log.warning("slack_ack_message_update_failed", alert_id=str(alert.id), exc_info=True)


@router.post("/{alert_id}/acknowledge", response_model=schemas.AlertRead)
def acknowledge(
    alert_id: uuid.UUID,
    user: User = AnalystOrAbove,
    session: Session = Depends(get_session),
) -> schemas.AlertRead:
    """Acknowledge an alert the caller has VIP scope over."""

    alert = _visible_alert(session, user, alert_id)
    acknowledged = acknowledge_alert(session, alert.id, user.id, source="api")
    return alert_read(session, acknowledged)
