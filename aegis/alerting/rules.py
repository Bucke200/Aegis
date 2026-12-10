"""Alert rule matching: scope, severity thresholds, quiet hours, and digests."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, time
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.events import IncidentChange, IncidentEvent
from aegis.common.models.enums import AlertChannel, AlertKind, AlertScope, Severity, UserRole
from aegis.common.models.ops import AlertRule, User, UserVipScope

DEFAULT_TIMEZONE = "Asia/Kolkata"
SEVERITY_ORDER: tuple[Severity, ...] = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
CREATED_EVENT_TYPE = "incident.created"


@dataclass(frozen=True)
class RuleDecision:
    """One rule firing for one matched VIP."""

    rule: AlertRule
    vip_id: uuid.UUID
    kind: AlertKind
    severity: Severity


def severity_rank(severity: Severity | str) -> int:
    """Rank a severity from low (0) to critical (3)."""

    return SEVERITY_ORDER.index(Severity(severity))


def effective_change(event: IncidentEvent, event_type: str | None = None) -> IncidentChange | None:
    """Resolve the change for v1 payloads, which carry no ``change`` field."""

    if event.change is not None:
        return event.change
    if event_type == CREATED_EVENT_TYPE:
        return IncidentChange.CREATED
    return None


def threshold_fires(rule: AlertRule, event: IncidentEvent, event_type: str | None = None) -> bool:
    """Whether an event crosses the rule threshold on creation or upward re-score."""

    if rule.enabled is False:
        return False
    if event.severity is None:
        return False
    change = effective_change(event, event_type)
    if change is IncidentChange.CREATED:
        return severity_rank(event.severity) >= severity_rank(rule.min_severity)
    if change is IncidentChange.RESCORED:
        if event.previous_severity is None:
            return False
        return (
            severity_rank(event.previous_severity) < severity_rank(rule.min_severity) <= severity_rank(event.severity)
        )
    return False


def _zone_for(name: str | None) -> ZoneInfo:
    try:
        return ZoneInfo(name or DEFAULT_TIMEZONE)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo(DEFAULT_TIMEZONE)


def _parse_time(value: Any) -> time | None:
    if not isinstance(value, str):
        return None
    parts = value.strip().split(":")
    if len(parts) not in {2, 3}:
        return None
    try:
        numbers = [int(part) for part in parts]
        return time(numbers[0], numbers[1], numbers[2] if len(numbers) == 3 else 0)
    except ValueError:
        return None


def is_in_quiet_hours(rule: AlertRule, moment: datetime) -> bool:
    """Whether a moment falls in the rule's quiet window in its own time zone."""

    quiet = rule.quiet_hours or {}
    if not isinstance(quiet, dict):
        return False
    start = _parse_time(quiet.get("start"))
    end = _parse_time(quiet.get("end"))
    if start is None or end is None or start == end:
        return False
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    local = aware.astimezone(_zone_for(rule.timezone)).time()
    if start < end:
        return start <= local < end
    return local >= start or local < end


def _digest_severity_values(rule: AlertRule) -> set[str]:
    values: set[str] = set()
    for item in rule.digest_severities or []:
        if isinstance(item, Severity):
            values.add(item.value)
        elif isinstance(item, str):
            values.add(item)
    return values


def decision_kind(
    rule: AlertRule, event: IncidentEvent, moment: datetime, event_type: str | None = None
) -> AlertKind | None:
    """Whether a firing rule alerts immediately or as a digest entry."""

    if not threshold_fires(rule, event, event_type):
        return None
    severity = event.severity
    if severity is None:
        return None
    if severity is Severity.CRITICAL:
        return AlertKind.IMMEDIATE
    if severity.value in _digest_severity_values(rule):
        return AlertKind.DIGEST
    if is_in_quiet_hours(rule, moment):
        return AlertKind.DIGEST
    return AlertKind.IMMEDIATE


def vip_scope_match(rule: AlertRule, event: IncidentEvent) -> list[uuid.UUID]:
    """VIPs matched by a VIP-scope rule."""

    if rule.scope is not AlertScope.VIP or rule.scope_id is None:
        return []
    return [rule.scope_id] if rule.scope_id in event.vip_ids else []


def scoped_vip_ids_for_user(session: Session, user: User) -> set[uuid.UUID] | None:
    """Mirror ``scoped_vip_ids``: admins and leads see every VIP."""

    if user.role in (UserRole.ADMIN, UserRole.LEAD):
        return None
    return set(session.execute(select(UserVipScope.vip_id).where(UserVipScope.user_id == user.id)).scalars())


def matched_vip_ids(session: Session, rule: AlertRule, event: IncidentEvent) -> list[uuid.UUID]:
    """VIPs in the event that the rule's scope covers."""

    if rule.scope is AlertScope.VIP:
        return vip_scope_match(rule, event)
    if rule.scope_id is None:
        return []
    user = session.get(User, rule.scope_id)
    if user is None or not user.is_active:
        return []
    scoped = scoped_vip_ids_for_user(session, user)
    matched: list[uuid.UUID] = []
    for vip_id in event.vip_ids:
        if vip_id not in matched and (scoped is None or vip_id in scoped):
            matched.append(vip_id)
    return matched


def evaluate_rule(
    rule: AlertRule,
    event: IncidentEvent,
    *,
    matched_vips: Sequence[uuid.UUID],
    moment: datetime,
    event_type: str | None = None,
) -> list[RuleDecision]:
    """Decisions for one rule over its matched VIPs."""

    kind = decision_kind(rule, event, moment, event_type)
    if kind is None or event.severity is None:
        return []
    decisions: list[RuleDecision] = []
    seen: set[uuid.UUID] = set()
    for vip_id in matched_vips:
        if vip_id in seen:
            continue
        seen.add(vip_id)
        decisions.append(RuleDecision(rule=rule, vip_id=vip_id, kind=kind, severity=event.severity))
    return decisions


def load_enabled_rules(session: Session) -> list[AlertRule]:
    """Load every enabled alert rule."""

    return list(session.execute(select(AlertRule).where(AlertRule.enabled.is_(True))).scalars())


def recipients_for_rule(session: Session, rule: AlertRule) -> list[tuple[AlertChannel, str]]:
    """Delivery recipients for a rule, defaulting user rules to the user."""

    recipients: list[tuple[AlertChannel, str]] = []
    seen: set[tuple[AlertChannel, str]] = set()
    for item in rule.recipients or []:
        if not isinstance(item, dict):
            continue
        address = item.get("address")
        if not isinstance(address, str) or not address.strip():
            continue
        try:
            channel = AlertChannel(str(item.get("channel", "")))
        except ValueError:
            continue
        key = (channel, address)
        if key not in seen:
            seen.add(key)
            recipients.append(key)
    if recipients or rule.scope is not AlertScope.USER or rule.scope_id is None:
        return recipients

    user = session.get(User, rule.scope_id)
    if user is None or not user.is_active:
        return recipients
    channels = {str(channel).lower() for channel in rule.channels or []}
    if not channels or "email" in channels:
        recipients.append((AlertChannel.EMAIL, user.email))
    if user.slack_user_id and (not channels or "slack" in channels):
        recipients.append((AlertChannel.SLACK, user.slack_user_id))
    return recipients
