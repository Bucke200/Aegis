"""Tests for alert grouping windows, throttling, and group keys (D-06)."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from aegis.alerting.grouping import apply_to_group, group_key_for, group_keys_for_event
from aegis.common.events import parse_incident_event
from aegis.common.models.enums import AlertChannel, AlertKind, AlertScope, Severity
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule
from aegis.common.models.reference import VIP

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

BASE = datetime(2026, 10, 13, 12, 0, tzinfo=UTC)
RECIPIENTS = [(AlertChannel.EMAIL, "team@example.test")]


def _render(alert: Alert, incident_id: uuid.UUID) -> dict[str, Any]:
    return {"incident_id": str(incident_id), "alert_id": str(alert.id) if alert.id else None}


def _cleanup(engine: Engine, vip_id: uuid.UUID | None, rule_id: uuid.UUID | None) -> None:
    with Session(engine) as session:
        session.rollback()
        if rule_id is not None:
            alert_ids = list(session.execute(select(Alert.id).where(Alert.rule_id == rule_id)).scalars())
            if alert_ids:
                session.execute(delete(AlertDelivery).where(AlertDelivery.alert_id.in_(alert_ids)))
                session.execute(delete(Alert).where(Alert.id.in_(alert_ids)))
            session.execute(delete(AlertRule).where(AlertRule.id == rule_id))
        if vip_id is not None:
            session.execute(delete(Alert).where(Alert.vip_id == vip_id))
            session.execute(delete(VIP).where(VIP.id == vip_id))
        session.commit()


def test_group_key_uses_campaign_before_account() -> None:
    vip_id, campaign_id, account_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    with_campaign = group_key_for(vip_id, campaign_id=campaign_id, account_id=account_id, threat_type="leak")
    same_campaign_other_account = group_key_for(
        vip_id, campaign_id=campaign_id, account_id=uuid.uuid4(), threat_type="leak"
    )
    by_account = group_key_for(vip_id, campaign_id=None, account_id=account_id, threat_type="leak")
    other_account = group_key_for(vip_id, campaign_id=None, account_id=uuid.uuid4(), threat_type="leak")

    assert with_campaign == same_campaign_other_account
    assert str(campaign_id) in with_campaign
    assert with_campaign != by_account
    assert by_account != other_account


def test_group_keys_for_event_unspecified_and_multiple_threat_types() -> None:
    vip_id, other_vip = uuid.uuid4(), uuid.uuid4()
    event = parse_incident_event(
        {
            "schema": 2,
            "incident_id": str(uuid.uuid4()),
            "vip_ids": [str(vip_id), str(other_vip), str(vip_id)],
            "severity": "high",
            "threat_types": [],
            "change": "created",
        }
    )
    keys = group_keys_for_event(event)
    assert [threat for _, threat, _ in keys] == ["unspecified", "unspecified"]
    assert keys[0][2].endswith(":unspecified")

    multi = parse_incident_event(
        {
            "schema": 2,
            "incident_id": str(uuid.uuid4()),
            "vip_ids": [str(vip_id)],
            "severity": "high",
            "threat_types": ["leak", "violent_threat", "leak"],
            "change": "created",
        }
    )
    assert [threat for _, threat, _ in group_keys_for_event(multi)] == ["leak", "violent_threat"]


def _seed(engine: Engine) -> tuple[uuid.UUID, uuid.UUID]:
    with Session(engine) as session:
        vip = VIP(name=f"Grouping VIP {uuid.uuid4().hex[:8]}")
        session.add(vip)
        session.flush()
        rule = AlertRule(scope=AlertScope.VIP, scope_id=vip.id, min_severity=Severity.LOW, enabled=True)
        session.add(rule)
        session.flush()
        ids = (vip.id, rule.id)
        session.commit()
    return ids


def _apply(
    session: Session,
    rule: AlertRule,
    vip_id: uuid.UUID,
    incident_id: uuid.UUID,
    *,
    now: datetime,
    key: str,
    severity: Severity = Severity.HIGH,
    kind: AlertKind = AlertKind.IMMEDIATE,
    threat_type: str = "violent_threat",
) -> Any:
    return apply_to_group(
        session,
        rule=rule,
        vip_id=vip_id,
        threat_type=threat_type,
        group_key=key,
        incident_id=incident_id,
        severity=severity,
        kind=kind,
        recipients=RECIPIENTS,
        now=now,
        render=_render,
    )


def _delivery_counts(session: Session, alert_id: uuid.UUID) -> dict[str, int]:
    rows = session.execute(
        select(AlertDelivery.kind, func.count()).where(AlertDelivery.alert_id == alert_id).group_by(AlertDelivery.kind)
    ).all()
    return {str(kind.value if kind is not None else None): int(count) for kind, count in rows}


@DB_REQUIRED
def test_grouping_appends_throttles_escalates_and_expires(pg_engine: Engine) -> None:
    vip_id, rule_id = _seed(pg_engine)
    try:
        with Session(pg_engine) as session:
            rule = session.get(AlertRule, rule_id)
            assert rule is not None
            account_id = uuid.uuid4()
            key = group_key_for(vip_id, campaign_id=None, account_id=account_id, threat_type="violent_threat")

            first = _apply(session, rule, vip_id, uuid.uuid4(), now=BASE, key=key)
            session.commit()
            alert_id = first.alert.id
            assert first.created is True
            assert first.delivery_kind is not None
            assert first.delivery_kind.value == "initial"
            assert first.alert.window_ends_at == BASE + timedelta(minutes=30)
            assert _delivery_counts(session, alert_id) == {"initial": 1}

            second_incident = uuid.uuid4()
            second = _apply(session, rule, vip_id, second_incident, now=BASE + timedelta(minutes=3), key=key)
            session.commit()
            assert second.alert.id == alert_id
            assert second.delivery_kind is None
            assert second_incident in second.alert.incident_ids
            assert _delivery_counts(session, alert_id) == {"initial": 1}

            third = _apply(session, rule, vip_id, uuid.uuid4(), now=BASE + timedelta(minutes=6), key=key)
            session.commit()
            assert third.alert.id == alert_id
            assert third.delivery_kind is not None
            assert third.delivery_kind.value == "update"
            assert third.alert.last_update_sent_at == BASE + timedelta(minutes=6)
            assert _delivery_counts(session, alert_id) == {"initial": 1, "update": 1}

            fourth = _apply(
                session,
                rule,
                vip_id,
                uuid.uuid4(),
                now=BASE + timedelta(minutes=7),
                key=key,
                severity=Severity.CRITICAL,
            )
            session.commit()
            assert fourth.alert.id == alert_id
            assert fourth.delivery_kind is not None
            assert fourth.delivery_kind.value == "update"
            assert fourth.alert.severity is Severity.CRITICAL
            assert _delivery_counts(session, alert_id) == {"initial": 1, "update": 2}

            fifth = _apply(session, rule, vip_id, uuid.uuid4(), now=BASE + timedelta(minutes=31), key=key)
            session.commit()
            assert fifth.alert.id != alert_id
            assert fifth.created is True
            assert _delivery_counts(session, fifth.alert.id) == {"initial": 1}

            digest_key = group_key_for(vip_id, campaign_id=None, account_id=account_id, threat_type="harassment")
            digest_first = _apply(
                session,
                rule,
                vip_id,
                uuid.uuid4(),
                now=BASE + timedelta(minutes=40),
                key=digest_key,
                kind=AlertKind.DIGEST,
                threat_type="harassment",
            )
            session.commit()
            digest_second = _apply(
                session,
                rule,
                vip_id,
                uuid.uuid4(),
                now=BASE + timedelta(minutes=41),
                key=digest_key,
                kind=AlertKind.DIGEST,
                threat_type="harassment",
            )
            session.commit()
            assert digest_second.alert.id == digest_first.alert.id
            assert digest_second.alert.kind is AlertKind.DIGEST
            assert _delivery_counts(session, digest_first.alert.id) == {}
    finally:
        _cleanup(pg_engine, vip_id, rule_id)


@DB_REQUIRED
def test_grouping_campaign_key_vs_account_key(pg_engine: Engine) -> None:
    vip_id, rule_id = _seed(pg_engine)
    try:
        with Session(pg_engine) as session:
            rule = session.get(AlertRule, rule_id)
            assert rule is not None
            campaign_id = uuid.uuid4()
            campaign_key = group_key_for(vip_id, campaign_id=campaign_id, account_id=uuid.uuid4(), threat_type="leak")
            outcome_one = _apply(session, rule, vip_id, uuid.uuid4(), now=BASE, key=campaign_key, threat_type="leak")
            session.commit()
            outcome_two = _apply(
                session,
                rule,
                vip_id,
                uuid.uuid4(),
                now=BASE + timedelta(minutes=10),
                key=group_key_for(vip_id, campaign_id=campaign_id, account_id=uuid.uuid4(), threat_type="leak"),
                threat_type="leak",
            )
            session.commit()
            assert outcome_two.alert.id == outcome_one.alert.id

            other_campaign = _apply(
                session,
                rule,
                vip_id,
                uuid.uuid4(),
                now=BASE + timedelta(minutes=11),
                key=group_key_for(vip_id, campaign_id=uuid.uuid4(), account_id=uuid.uuid4(), threat_type="leak"),
                threat_type="leak",
            )
            session.commit()
            assert other_campaign.alert.id != outcome_one.alert.id
    finally:
        _cleanup(pg_engine, vip_id, rule_id)
