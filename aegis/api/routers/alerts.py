"""Alert list, acknowledgement, Slack interactions, and alert-rule endpoints."""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from aegis.alerting.ack import AlertNotFoundError, acknowledge_alert, verify_slack_signature
from aegis.alerting.channels.slack import SlackChannel
from aegis.alerting.render import render_alert
from aegis.api import schemas
from aegis.api.dependencies import ensure_vip_access, get_current_user, require_role, scoped_vip_ids
from aegis.common.audit import record
from aegis.common.config import get_settings
from aegis.common.db import get_session
from aegis.common.logging import get_logger
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryStatus,
    AlertKind,
    AlertScope,
    Severity,
    UserRole,
)
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule, User
from aegis.common.models.reference import VIP

router = APIRouter(prefix="/alerts", tags=["alerts"])

AnalystOrAbove = Depends(require_role(UserRole.ANALYST, UserRole.LEAD, UserRole.ADMIN))
_log = get_logger("aegis.alerts")


def get_slack_channel() -> SlackChannel:
    """Build the Slack channel used to rewrite acknowledged messages."""

    return SlackChannel(get_settings())


def alert_read(session: Session, alert: Alert) -> schemas.AlertRead:
    """An alert with its delivery states, for API responses."""

    return alert_reads(session, [alert])[0]


def alert_reads(session: Session, alerts: list[Alert]) -> list[schemas.AlertRead]:
    """Alerts with their delivery states loaded in one query."""

    if not alerts:
        return []
    alert_ids = [alert.id for alert in alerts]
    deliveries = list(
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id.in_(alert_ids))
            .order_by(AlertDelivery.channel, AlertDelivery.id)
        ).scalars()
    )
    by_alert: dict[uuid.UUID, list[AlertDelivery]] = {}
    for row in deliveries:
        if row.alert_id is not None:
            by_alert.setdefault(row.alert_id, []).append(row)
    reads: list[schemas.AlertRead] = []
    for alert in alerts:
        read = schemas.AlertRead.model_validate(alert)
        read.deliveries = [schemas.AlertDeliveryRead.model_validate(row) for row in by_alert.get(alert.id, [])]
        reads.append(read)
    return reads


def alert_visible(session: Session, user: User, alert: Alert) -> bool:
    """Whether the caller may see this alert under strict VIP scope.

    An alert carrying a VIP is visible only inside that VIP's scope; the
    incident-link fallback applies only to VIP-less alerts. A VIP-less
    assignment alert is also visible to its assignee.
    """

    scopes = scoped_vip_ids(session, user)
    if scopes is None:
        return True
    if alert.vip_id is not None:
        return alert.vip_id in scopes
    if alert.user_id is not None and alert.user_id == user.id:
        return True
    if alert.kind is AlertKind.ASSIGNMENT and alert.incident_ids:
        assigned = (
            session.execute(
                select(Incident.id).where(Incident.id.in_(alert.incident_ids)).where(Incident.assignee_id == user.id)
            ).first()
            is not None
        )
        if assigned:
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


@router.get("", response_model=list[schemas.AlertRead])
def list_alerts(
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
    alert_status: str | None = Query(default=None, alias="status", pattern="^(acknowledged|unacknowledged)$"),
    severity: list[Severity] = Query(default=[]),
    vip_id: list[uuid.UUID] = Query(default=[]),
    kind: list[AlertKind] = Query(default=[]),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[schemas.AlertRead]:
    """Alerts visible to the caller, newest first."""

    statement = select(Alert).order_by(Alert.created_at.desc(), Alert.id.desc())
    scopes = scoped_vip_ids(session, user)
    if scopes is not None:
        scoped_incident = (
            select(IncidentVip.incident_id)
            .where(IncidentVip.incident_id == func.any(Alert.incident_ids))
            .where(IncidentVip.vip_id.in_(scopes))
        )
        assigned_incident = (
            select(Incident.id)
            .where(Incident.id == func.any(Alert.incident_ids))
            .where(Incident.assignee_id == user.id)
        )
        statement = statement.where(
            or_(
                Alert.vip_id.in_(scopes),
                Alert.vip_id.is_(None) & (Alert.user_id == user.id),
                Alert.vip_id.is_(None) & (Alert.kind == AlertKind.ASSIGNMENT) & assigned_incident.exists(),
                Alert.vip_id.is_(None) & scoped_incident.exists(),
            )
        )
    if alert_status == "acknowledged":
        statement = statement.where(Alert.acknowledged_at.is_not(None))
    elif alert_status == "unacknowledged":
        statement = statement.where(Alert.acknowledged_at.is_(None))
    if severity:
        statement = statement.where(Alert.severity.in_(severity))
    if vip_id:
        statement = statement.where(Alert.vip_id.in_(vip_id))
    if kind:
        statement = statement.where(Alert.kind.in_(kind))
    alerts = list(session.execute(statement.limit(limit)).scalars())
    return alert_reads(session, alerts)


def _rule_read(rule: AlertRule) -> schemas.AlertRuleRead:
    return schemas.AlertRuleRead.model_validate(rule)


def _recipients_payload(recipients: list[schemas.AlertRuleRecipient]) -> list[dict[str, str]]:
    return [{"channel": item.channel.value, "address": item.address} for item in recipients]


def _check_vip_rule_manageable(session: Session, user: User, vip_id: uuid.UUID) -> None:
    if user.role not in (UserRole.LEAD, UserRole.ADMIN):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only Leads and Admins manage VIP rules")
    ensure_vip_access(session, user, vip_id)
    if session.get(VIP, vip_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VIP not found")


def _check_user_rule_manageable(session: Session, user: User, target_user_id: uuid.UUID) -> None:
    if user.role is not UserRole.ADMIN and target_user_id != user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "users manage only their own rules")
    if session.get(User, target_user_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")


def _manageable_rule(session: Session, user: User, rule_id: uuid.UUID) -> AlertRule:
    """The rule if the caller may manage it; role failures are 403, hidden rules 404."""

    rule = session.get(AlertRule, rule_id)
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"alert rule {rule_id} not found")
    if user.role is UserRole.ADMIN:
        return rule
    if rule.scope is AlertScope.USER:
        if rule.scope_id != user.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"alert rule {rule_id} not found")
        return rule
    if user.role is not UserRole.LEAD:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only Leads and Admins manage VIP rules")
    scopes = scoped_vip_ids(session, user)
    if scopes is None or rule.scope_id is None or rule.scope_id not in scopes:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"alert rule {rule_id} not found")
    return rule


@router.get("/rules", response_model=list[schemas.AlertRuleRead])
def list_rules(
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> list[schemas.AlertRuleRead]:
    """Rules the caller may see: their own, plus VIP rules inside their scope."""

    statement = select(AlertRule).order_by(AlertRule.created_at, AlertRule.id)
    scopes = scoped_vip_ids(session, user)
    if scopes is not None:
        conditions = [(AlertRule.scope == AlertScope.USER) & (AlertRule.scope_id == user.id)]
        if scopes:
            conditions.append((AlertRule.scope == AlertScope.VIP) & AlertRule.scope_id.in_(scopes))
        statement = statement.where(or_(*conditions))
    return [_rule_read(rule) for rule in session.execute(statement).scalars()]


@router.post("/rules", response_model=schemas.AlertRuleRead, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: schemas.AlertRuleCreate,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> schemas.AlertRuleRead:
    """Create a rule the caller may manage."""

    if payload.scope is AlertScope.VIP:
        _check_vip_rule_manageable(session, user, payload.scope_id)
    else:
        _check_user_rule_manageable(session, user, payload.scope_id)
    rule = AlertRule(
        scope=payload.scope,
        scope_id=payload.scope_id,
        min_severity=payload.min_severity,
        channels=[channel.value for channel in payload.channels],
        quiet_hours=payload.quiet_hours,
        escalation_after=payload.escalation_after,
        secondary_recipient=payload.secondary_recipient,
        name=payload.name,
        enabled=payload.enabled,
        recipients=_recipients_payload(payload.recipients),
        digest_severities=[severity.value for severity in payload.digest_severities],
        digest_interval=payload.digest_interval,
        timezone=payload.timezone,
        created_by=user.id,
    )
    session.add(rule)
    session.flush()
    record(
        session,
        action="alert_rule.created",
        target=str(rule.id),
        details={"scope": rule.scope.value, "scope_id": str(payload.scope_id)},
        actor_id=user.id,
    )
    session.flush()
    return _rule_read(rule)


@router.patch("/rules/{rule_id}", response_model=schemas.AlertRuleRead)
def update_rule(
    rule_id: uuid.UUID,
    payload: schemas.AlertRuleUpdate,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> schemas.AlertRuleRead:
    """Update a manageable rule; the scope may only move to a scope the caller manages."""

    rule = _manageable_rule(session, user, rule_id)
    supplied = payload.model_fields_set
    scope_changed = "scope" in supplied and payload.scope is not None and payload.scope is not rule.scope
    if scope_changed and ("scope_id" not in supplied or payload.scope_id is None):
        raise HTTPException(422, "scope_id is required when the scope changes")
    effective_scope = payload.scope if "scope" in supplied and payload.scope is not None else rule.scope
    effective_scope_id = rule.scope_id
    if "scope_id" in supplied and payload.scope_id is not None:
        effective_scope_id = payload.scope_id
    scope_moved = effective_scope is not rule.scope or effective_scope_id != rule.scope_id
    if scope_moved:
        if effective_scope_id is None:
            raise HTTPException(422, "scope_id is required when the scope changes")
        if effective_scope is AlertScope.VIP:
            _check_vip_rule_manageable(session, user, effective_scope_id)
        else:
            _check_user_rule_manageable(session, user, effective_scope_id)
    effective_secondary = payload.secondary_recipient if "secondary_recipient" in supplied else rule.secondary_recipient
    if effective_scope is AlertScope.USER:
        if payload.recipients:
            raise HTTPException(422, "user-scope rules use the owner's default recipients")
        if effective_secondary:
            raise HTTPException(422, "user-scope rules escalate to the owner's default recipients")
    if "name" in supplied and payload.name is not None:
        rule.name = payload.name
    if scope_moved:
        rule.scope = effective_scope
        rule.scope_id = effective_scope_id
        if effective_scope is AlertScope.USER:
            rule.recipients = []
    if "min_severity" in supplied and payload.min_severity is not None:
        rule.min_severity = payload.min_severity
    if "channels" in supplied and payload.channels is not None:
        rule.channels = [channel.value for channel in payload.channels]
    if "quiet_hours" in supplied:
        rule.quiet_hours = payload.quiet_hours
    if "escalation_after" in supplied:
        rule.escalation_after = payload.escalation_after
    if "secondary_recipient" in supplied:
        rule.secondary_recipient = payload.secondary_recipient
    if "enabled" in supplied and payload.enabled is not None:
        rule.enabled = payload.enabled
    if "recipients" in supplied and payload.recipients is not None:
        rule.recipients = _recipients_payload(payload.recipients)
    if "digest_severities" in supplied and payload.digest_severities is not None:
        rule.digest_severities = [severity.value for severity in payload.digest_severities]
    if "digest_interval" in supplied:
        rule.digest_interval = payload.digest_interval
    if "timezone" in supplied and payload.timezone is not None:
        rule.timezone = payload.timezone
    record(
        session,
        action="alert_rule.updated",
        target=str(rule.id),
        details={"fields": sorted(supplied)},
        actor_id=user.id,
    )
    session.flush()
    return _rule_read(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> None:
    """Delete a manageable rule."""

    rule = _manageable_rule(session, user, rule_id)
    record(
        session,
        action="alert_rule.deleted",
        target=str(rule.id),
        details={"scope": rule.scope.value},
        actor_id=user.id,
    )
    session.delete(rule)
    session.flush()


def _slack_ack_denial_reason(session: Session, user: User, alert: Alert) -> str | None:
    """Why a mapped Slack user's acknowledgement is refused, if it is.

    A mapped but deactivated account is denied rather than treated as
    unmapped: the mapping exists, so the acknowledgement is attributable and
    must not fall back to the null-actor path.
    """

    if user.role not in (UserRole.ADMIN, UserRole.LEAD, UserRole.ANALYST):
        return "role"
    if not user.is_active:
        return "inactive_user"
    if not alert_visible(session, user, alert):
        return "scope"
    return None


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
        mapped_users = list(
            session.execute(
                select(User).where(User.slack_user_id == slack_user_id).order_by(User.id).limit(2)
            ).scalars()
        )
        if len(mapped_users) > 1:
            _log.error(
                "slack_user_id_duplicate_mapping",
                slack_user_id=slack_user_id,
                user_ids=[str(row.id) for row in mapped_users],
            )
        mapped_user = mapped_users[0] if mapped_users else None
    alert_row = session.get(Alert, alert_id)
    if alert_row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"alert {alert_id} not found")
    denial_reason = _slack_ack_denial_reason(session, mapped_user, alert_row) if mapped_user is not None else None
    if denial_reason is not None:
        record(
            session,
            action="alert.acknowledgement_denied",
            target=str(alert_row.id),
            details={"source": "slack", "slack_user_id": slack_user_id, "reason": denial_reason},
            actor_id=mapped_user.id if mapped_user is not None else None,
        )
        session.flush()
        session.commit()
        _log.warning(
            "slack_ack_denied",
            alert_id=str(alert_row.id),
            slack_user_id=slack_user_id,
            reason=denial_reason,
        )
        return {"ok": True}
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
    """The render of the latest sent Slack delivery for the alert.

    Only sent deliveries carry a delivered message, so a pending delivery
    (an update still in the queue) never replaces the acknowledged text.
    """

    delivery = (
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id == alert.id)
            .where(AlertDelivery.channel == AlertChannel.SLACK)
            .where(AlertDelivery.status == AlertDeliveryStatus.SENT)
            .where(AlertDelivery.rendered.is_not(None))
            .order_by(AlertDelivery.sent_at.desc().nulls_last(), AlertDelivery.id.desc())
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
