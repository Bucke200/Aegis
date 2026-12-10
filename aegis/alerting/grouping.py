"""Alert grouping within a thirty minute window (D-06)."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.alerting.rules import severity_rank
from aegis.common.events import IncidentEvent
from aegis.common.models.enums import AlertChannel, AlertDeliveryKind, AlertKind, Severity
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule

GROUP_WINDOW = timedelta(minutes=30)
UPDATE_THROTTLE = timedelta(minutes=5)
UNSPECIFIED = "unspecified"

RenderFn = Callable[[Alert, uuid.UUID], dict[str, Any]]


@dataclass(frozen=True)
class GroupingResult:
    """The alert a match landed in and any delivery created for it."""

    alert: Alert
    created: bool
    delivery_kind: AlertDeliveryKind | None


def group_key_for(
    vip_id: uuid.UUID,
    *,
    campaign_id: uuid.UUID | None,
    account_id: uuid.UUID | None,
    threat_type: str | None,
) -> str:
    """Group key of (VIP, campaign or author account, threat type)."""

    actor = campaign_id or account_id
    actor_part = str(actor) if actor is not None else UNSPECIFIED
    return f"{vip_id}:{actor_part}:{threat_type or UNSPECIFIED}"


def group_keys_for_event(event: IncidentEvent) -> list[tuple[uuid.UUID, str, str]]:
    """One (VIP, threat type, group key) per VIP and threat type carried."""

    threat_types: list[str] = []
    for threat_type in event.threat_types or [UNSPECIFIED]:
        cleaned = threat_type or UNSPECIFIED
        if cleaned not in threat_types:
            threat_types.append(cleaned)

    keys: list[tuple[uuid.UUID, str, str]] = []
    seen_vips: set[uuid.UUID] = set()
    for vip_id in event.vip_ids:
        if vip_id in seen_vips:
            continue
        seen_vips.add(vip_id)
        for threat_type in threat_types:
            key = group_key_for(
                vip_id,
                campaign_id=event.campaign_id,
                account_id=event.account_id,
                threat_type=threat_type,
            )
            keys.append((vip_id, threat_type, key))
    return keys


def _open_alert(
    session: Session,
    *,
    rule_id: uuid.UUID | None,
    group_key: str,
    kind: AlertKind,
    now: datetime,
) -> Alert | None:
    statement = (
        select(Alert)
        .where(
            Alert.group_key == group_key,
            Alert.kind == kind,
            Alert.window_ends_at.is_not(None),
            Alert.window_ends_at > now,
        )
        .order_by(Alert.created_at.desc())
    )
    if rule_id is None:
        statement = statement.where(Alert.rule_id.is_(None))
    else:
        statement = statement.where(Alert.rule_id == rule_id)
    return session.execute(statement).scalars().first()


def _deliveries(
    session: Session,
    alert: Alert,
    *,
    kind: AlertDeliveryKind,
    incident_id: uuid.UUID,
    recipients: Sequence[tuple[AlertChannel, str]],
    render: RenderFn | None,
) -> bool:
    if not recipients:
        return False
    rendered = render(alert, incident_id) if render is not None else {}
    for channel, address in recipients:
        session.add(
            AlertDelivery(
                alert_id=alert.id,
                channel=channel,
                recipient=address,
                kind=kind,
                rendered=dict(rendered),
            )
        )
    return True


def apply_to_group(
    session: Session,
    *,
    rule: AlertRule,
    vip_id: uuid.UUID,
    threat_type: str,
    group_key: str,
    incident_id: uuid.UUID,
    severity: Severity,
    kind: AlertKind,
    recipients: Sequence[tuple[AlertChannel, str]],
    now: datetime,
    render: RenderFn | None = None,
) -> GroupingResult:
    """Append a match to its open alert or open a new alert for it."""

    existing = _open_alert(session, rule_id=rule.id, group_key=group_key, kind=kind, now=now)
    if existing is None:
        alert = Alert(
            rule_id=rule.id,
            incident_ids=[incident_id],
            group_key=group_key,
            vip_id=vip_id,
            severity=severity,
            threat_type=threat_type,
            kind=kind,
            window_ends_at=now + GROUP_WINDOW,
            last_update_sent_at=now if kind is AlertKind.IMMEDIATE else None,
        )
        session.add(alert)
        session.flush()
        if kind is AlertKind.DIGEST:
            return GroupingResult(alert=alert, created=True, delivery_kind=None)
        created = _deliveries(
            session,
            alert,
            kind=AlertDeliveryKind.INITIAL,
            incident_id=incident_id,
            recipients=recipients,
            render=render,
        )
        session.flush()
        return GroupingResult(
            alert=alert,
            created=True,
            delivery_kind=AlertDeliveryKind.INITIAL if created else None,
        )

    previous_severity = existing.severity
    if incident_id not in existing.incident_ids:
        existing.incident_ids = [*existing.incident_ids, incident_id]
    if previous_severity is None or severity_rank(severity) > severity_rank(previous_severity):
        existing.severity = severity
    session.flush()

    if kind is AlertKind.DIGEST:
        return GroupingResult(alert=existing, created=False, delivery_kind=None)

    bypass = severity is Severity.CRITICAL and (
        previous_severity is None or severity_rank(previous_severity) < severity_rank(Severity.CRITICAL)
    )
    last = existing.last_update_sent_at
    if last is not None and not bypass and now - last < UPDATE_THROTTLE:
        return GroupingResult(alert=existing, created=False, delivery_kind=None)

    created = _deliveries(
        session,
        existing,
        kind=AlertDeliveryKind.UPDATE,
        incident_id=incident_id,
        recipients=recipients,
        render=render,
    )
    if created:
        existing.last_update_sent_at = now
    session.flush()
    return GroupingResult(
        alert=existing,
        created=False,
        delivery_kind=AlertDeliveryKind.UPDATE if created else None,
    )
