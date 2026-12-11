"""Scheduler jobs that escalate critical alerts and bundle digests."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.alerting.render import render_alert
from aegis.alerting.rules import DEFAULT_TIMEZONE, recipients_for_rule
from aegis.common.config import get_settings
from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    AlertScope,
    DigestInterval,
    Severity,
)
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule

_log = get_logger("alerting.jobs")

HOURLY_BOUNDARY_MINUTE = 5
DAILY_BOUNDARY = time(9, 0)
SEVERITY_ORDER: tuple[Severity, ...] = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
_warned_timezones: set[str] = set()


def _zone_for(name: str | None) -> ZoneInfo:
    """The rule's zone, falling back to Asia/Kolkata when it is unusable.

    A missing or malformed zone name never fails a digest: the fallback zone
    is used and the malformed value is logged once per distinct name for the
    lifetime of the process.
    """

    try:
        return ZoneInfo(name or DEFAULT_TIMEZONE)
    except (ZoneInfoNotFoundError, ValueError):
        key = name or ""
        if key not in _warned_timezones:
            _warned_timezones.add(key)
            _log.warning("alert_rule_timezone_malformed", timezone=name)
        return ZoneInfo(DEFAULT_TIMEZONE)


def digest_boundary_before(moment: datetime, timezone_name: str | None, interval: DigestInterval) -> datetime:
    """The most recent digest boundary at or before ``moment`` in the rule's zone."""

    zone = _zone_for(timezone_name)
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    local = aware.astimezone(zone)
    if interval is DigestInterval.DAILY:
        candidate = datetime.combine(local.date(), DAILY_BOUNDARY, tzinfo=zone)
        if candidate > local:
            candidate = datetime.combine(local.date() - timedelta(days=1), DAILY_BOUNDARY, tzinfo=zone)
    else:
        candidate = local.replace(minute=HOURLY_BOUNDARY_MINUTE, second=0, microsecond=0)
        if candidate > local:
            candidate -= timedelta(hours=1)
    return candidate.astimezone(UTC)


def parse_secondary_recipient(value: str | None) -> tuple[AlertChannel, str] | None:
    """Parse an ``email:<address>`` or ``slack:<id>`` secondary recipient."""

    if not value:
        return None
    prefix, separator, address = value.partition(":")
    if not separator or not address.strip():
        return None
    try:
        channel = AlertChannel(prefix.strip().lower())
    except ValueError:
        return None
    if channel is AlertChannel.SMS:
        return None
    return channel, address.strip()


def escalation_recipients(session: Session, rule: AlertRule) -> list[tuple[AlertChannel, str]]:
    """The addresses an escalation for this rule is delivered to.

    A user-scope rule escalates to the owner's default recipients only; its
    stored ``secondary_recipient`` is ignored, so a rule that reached the
    database outside the API cannot forward an alert to an outside address.
    The owner is re-notified at escalation because the owner is the only
    recipient the rule may use. A VIP-scope rule escalates to its parsed
    secondary recipient.
    """

    if rule.scope is AlertScope.USER:
        return recipients_for_rule(session, rule)
    parsed = parse_secondary_recipient(rule.secondary_recipient)
    return [parsed] if parsed is not None else []


def _stored_rendered(session: Session, alert: Alert, dashboard_base_url: str) -> dict[str, Any]:
    latest_sent = (
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id == alert.id)
            .where(AlertDelivery.status == AlertDeliveryStatus.SENT)
            .where(AlertDelivery.rendered.is_not(None))
            .order_by(AlertDelivery.sent_at.desc().nulls_last(), AlertDelivery.id.desc())
        )
        .scalars()
        .first()
    )
    if latest_sent is not None and isinstance(latest_sent.rendered, dict) and latest_sent.rendered:
        return dict(latest_sent.rendered)
    deliveries = list(
        session.execute(
            select(AlertDelivery)
            .where(AlertDelivery.alert_id == alert.id)
            .where(AlertDelivery.rendered.is_not(None))
            .order_by(AlertDelivery.id)
        ).scalars()
    )
    chosen = next(
        (row for row in deliveries if row.kind is AlertDeliveryKind.INITIAL),
        deliveries[0] if deliveries else None,
    )
    if chosen is not None and isinstance(chosen.rendered, dict) and chosen.rendered:
        return dict(chosen.rendered)
    if alert.incident_ids:
        return render_alert(session, alert.incident_ids[0], alert, dashboard_base_url=dashboard_base_url)
    return {"title": "Aegis alert", "alert_id": str(alert.id)}


def _escalate(
    session: Session,
    *,
    moment: datetime,
    default_minutes: int,
    dashboard_base_url: str,
) -> int:
    rows = list(
        session.execute(
            select(Alert, AlertRule)
            .outerjoin(AlertRule, Alert.rule_id == AlertRule.id)
            .where(Alert.kind == AlertKind.IMMEDIATE)
            .where(Alert.severity == Severity.CRITICAL)
            .where(Alert.acknowledged_at.is_(None))
            .where(Alert.escalated_at.is_(None))
            .where(Alert.created_at.is_not(None))
            .order_by(Alert.created_at, Alert.id)
            .with_for_update(of=Alert, skip_locked=False)
        )
    )
    created = 0
    for alert, rule in rows:
        try:
            with session.begin_nested():
                minutes = default_minutes
                if rule is not None and rule.escalation_after is not None:
                    minutes = rule.escalation_after
                if alert.created_at is None or alert.created_at + timedelta(minutes=minutes) > moment:
                    continue
                if rule is None:
                    alert.escalated_at = moment
                    session.flush()
                    _log.warning("alert_escalation_skipped_no_rule", alert_id=str(alert.id))
                    continue
                recipients = escalation_recipients(session, rule)
                if not recipients:
                    alert.escalated_at = moment
                    session.flush()
                    _log.warning("alert_escalation_skipped_no_recipient", alert_id=str(alert.id), rule_id=str(rule.id))
                    continue
                render = _stored_rendered(session, alert, dashboard_base_url)
                for channel, address in recipients:
                    session.add(
                        AlertDelivery(
                            alert_id=alert.id,
                            channel=channel,
                            recipient=address,
                            kind=AlertDeliveryKind.ESCALATION,
                            rendered=render,
                        )
                    )
                alert.escalated_at = moment
                session.flush()
                created += 1
        except Exception:
            _log.warning("alert_escalation_failed", alert_id=str(alert.id), exc_info=True)
            continue
    session.flush()
    return created


def escalate_alerts(
    session: Session | None = None,
    *,
    now: datetime | None = None,
    default_minutes: int | None = None,
    dashboard_base_url: str | None = None,
) -> int:
    """Escalate each due unacknowledged critical alert exactly once."""

    settings = get_settings()
    moment = now if now is not None else datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    minutes = default_minutes if default_minutes is not None else settings.alert_default_escalation_minutes
    base_url = dashboard_base_url if dashboard_base_url is not None else settings.dashboard_base_url
    if session is not None:
        return _escalate(session, moment=moment, default_minutes=minutes, dashboard_base_url=base_url)
    with session_scope() as owned:
        return _escalate(owned, moment=moment, default_minutes=minutes, dashboard_base_url=base_url)


def _close_orphan_digests(session: Session, *, moment: datetime) -> int:
    orphans = list(
        session.execute(
            select(Alert)
            .where(Alert.kind == AlertKind.DIGEST)
            .where(Alert.rule_id.is_(None))
            .where(Alert.digest_sent_at.is_(None))
            .with_for_update(of=Alert)
        ).scalars()
    )
    for alert in orphans:
        _log.warning("alert_digest_rule_deleted", alert_id=str(alert.id))
        alert.digest_sent_at = moment
    if orphans:
        session.flush()
    return len(orphans)


def _severity_value(alert: Alert, entry: Mapping[str, Any]) -> str:
    entry_severity = entry.get("severity")
    if isinstance(entry_severity, str) and entry_severity:
        return entry_severity
    return alert.severity.value if alert.severity is not None else ""


def _send_digest_for_rule(
    session: Session,
    rule: AlertRule,
    *,
    moment: datetime,
    interval: DigestInterval,
    dashboard_base_url: str,
) -> int:
    """Bundle the rule's due digest alerts into one delivery per recipient.

    A rule that resolves to no recipient (an inactive or missing owner, or no
    addresses) closes its due alerts unsent: they are marked as sent so the
    digest is not retried every tick, and the closure is logged once with the
    rule id and the number of closed alerts.
    """

    deliveries_created = 0
    rule_interval = rule.digest_interval if rule.digest_interval is not None else DigestInterval.HOURLY
    if DigestInterval(rule_interval) is not interval:
        return 0
    boundary = digest_boundary_before(moment, rule.timezone, interval)
    alerts = list(
        session.execute(
            select(Alert)
            .where(Alert.rule_id == rule.id)
            .where(Alert.kind == AlertKind.DIGEST)
            .where(Alert.digest_sent_at.is_(None))
            .where(Alert.created_at.is_not(None))
            .where(Alert.created_at <= boundary)
            .order_by(Alert.created_at, Alert.id)
            .with_for_update(of=Alert)
        ).scalars()
    )
    if not alerts:
        return 0
    recipients = recipients_for_rule(session, rule)
    if not recipients:
        for alert in alerts:
            alert.digest_sent_at = moment
        session.flush()
        _log.warning("alert_digest_closed_no_recipients", rule_id=str(rule.id), alerts=len(alerts))
        return 0
    entries: list[dict[str, Any]] = []
    for alert in alerts:
        if alert.incident_ids:
            entries.append(render_alert(session, alert.incident_ids[0], alert, dashboard_base_url=dashboard_base_url))
        else:
            entries.append({"title": "Aegis alert", "alert_id": str(alert.id)})
    severities = [_severity_value(alert, entry) for alert, entry in zip(alerts, entries, strict=True)]
    highest = ""
    for candidate in SEVERITY_ORDER:
        if candidate.value in severities:
            highest = candidate.value
    vip_names = sorted(
        {str(name) for entry in entries if isinstance(entry.get("vip_names"), list) for name in entry["vip_names"]}
    )
    count = len(alerts)
    noun = "alert" if count == 1 else "alerts"
    dashboard_url = entries[0].get("dashboard_url") if entries else None
    bundle: dict[str, Any] = {
        "kind": "digest",
        "title": f"Aegis digest: {count} {noun}",
        "summary": f"{count} {noun} awaiting review.",
        "alert_ids": [str(alert.id) for alert in alerts],
        "alerts": entries,
        "count": count,
        "severity": highest,
        "vip_names": vip_names,
        "dashboard_url": dashboard_url
        if isinstance(dashboard_url, str)
        else f"{dashboard_base_url.rstrip('/')}/alerts",
    }
    for channel, address in recipients:
        session.add(
            AlertDelivery(
                alert_id=None,
                channel=channel,
                recipient=address,
                kind=AlertDeliveryKind.DIGEST,
                rendered=bundle,
            )
        )
        deliveries_created += 1
    for alert in alerts:
        alert.digest_sent_at = moment

    session.flush()
    return deliveries_created


def _send_digests(
    session: Session,
    *,
    moment: datetime,
    interval: DigestInterval,
    dashboard_base_url: str,
) -> int:
    _close_orphan_digests(session, moment=moment)
    rules = list(session.execute(select(AlertRule).order_by(AlertRule.id)).scalars())
    deliveries_created = 0
    for rule in rules:
        try:
            with session.begin_nested():
                deliveries_created += _send_digest_for_rule(
                    session,
                    rule,
                    moment=moment,
                    interval=interval,
                    dashboard_base_url=dashboard_base_url,
                )
        except Exception:
            _log.warning("alert_digest_failed", rule_id=str(rule.id), exc_info=True)
            continue
    session.flush()
    return deliveries_created


def _run_digests(
    session: Session | None,
    *,
    now: datetime | None,
    dashboard_base_url: str | None,
    interval: DigestInterval,
) -> int:
    settings = get_settings()
    moment = now if now is not None else datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    base_url = dashboard_base_url if dashboard_base_url is not None else settings.dashboard_base_url
    if session is not None:
        return _send_digests(session, moment=moment, interval=interval, dashboard_base_url=base_url)
    with session_scope() as owned:
        return _send_digests(owned, moment=moment, interval=interval, dashboard_base_url=base_url)


def send_hourly_digests(
    session: Session | None = None,
    *,
    now: datetime | None = None,
    dashboard_base_url: str | None = None,
) -> int:
    """Bundle due hourly digest alerts, one delivery per rule recipient and channel."""

    return _run_digests(session, now=now, dashboard_base_url=dashboard_base_url, interval=DigestInterval.HOURLY)


def send_daily_digests(
    session: Session | None = None,
    *,
    now: datetime | None = None,
    dashboard_base_url: str | None = None,
) -> int:
    """Bundle due daily digest alerts, one delivery per rule recipient and channel."""

    return _run_digests(session, now=now, dashboard_base_url=dashboard_base_url, interval=DigestInterval.DAILY)
