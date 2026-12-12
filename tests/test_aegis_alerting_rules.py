"""Table-driven tests for alert rule firing, quiet hours, and scope."""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, cast

import pytest
import structlog
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

import aegis.alerting.rules as rules_module
from aegis.alerting.rules import (
    decision_kind,
    evaluate_rule,
    is_in_quiet_hours,
    matched_vip_ids,
    recipients_for_rule,
    threshold_fires,
    vip_scope_match,
)
from aegis.common.events import IncidentChange, IncidentEvent, parse_incident_event
from aegis.common.models.enums import AlertChannel, AlertScope, Severity, UserRole
from aegis.common.models.ops import AlertRule, User, UserVipScope
from aegis.common.models.reference import VIP

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

MIDDAY_UTC = datetime(2026, 10, 13, 6, 30, tzinfo=UTC)


@pytest.fixture
def stdlib_structlog() -> Iterator[None]:
    previous = structlog.get_config()
    structlog.configure(
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.make_filtering_bound_logger(logging.DEBUG),
    )
    try:
        yield
    finally:
        structlog.configure(**previous)


def make_rule(**overrides: Any) -> AlertRule:
    values: dict[str, Any] = {
        "scope": AlertScope.VIP,
        "scope_id": uuid.uuid4(),
        "min_severity": Severity.HIGH,
        "channels": [],
        "quiet_hours": None,
        "digest_severities": [],
        "timezone": "Asia/Kolkata",
        "enabled": True,
    }
    values.update(overrides)
    return AlertRule(**values)


def make_event(**overrides: Any) -> IncidentEvent:
    payload: dict[str, Any] = {
        "schema": 2,
        "incident_id": str(uuid.uuid4()),
        "subject_type": "item",
        "item_id": str(uuid.uuid4()),
        "account_id": str(uuid.uuid4()),
        "campaign_id": None,
        "vip_ids": [],
        "severity": "high",
        "previous_severity": None,
        "risk_score": 0.8,
        "status": "new",
        "threat_types": ["violent_threat"],
        "change": "created",
    }
    payload.update(overrides)
    return parse_incident_event(payload)


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("low", False),
        ("medium", False),
        ("high", True),
        ("critical", True),
    ],
)
def test_created_fires_at_or_above_threshold(severity: str, expected: bool) -> None:
    rule = make_rule(min_severity=Severity.HIGH)
    event = make_event(severity=severity, change=IncidentChange.CREATED.value)

    assert threshold_fires(rule, event) is expected


@pytest.mark.parametrize(
    ("previous", "severity", "expected"),
    [
        ("low", "high", True),
        ("medium", "high", True),
        ("medium", "critical", True),
        ("critical", "critical", False),
        ("high", "critical", False),
        ("critical", "high", False),
        ("high", "high", False),
        ("low", "medium", False),
        (None, "critical", False),
    ],
)
def test_rescored_fires_only_on_upward_crossing(previous: str | None, severity: str, expected: bool) -> None:
    rule = make_rule(min_severity=Severity.HIGH)
    event = make_event(
        change=IncidentChange.RESCORED.value,
        previous_severity=previous,
        severity=severity,
    )

    assert threshold_fires(rule, event) is expected


@pytest.mark.parametrize(
    "change",
    [
        IncidentChange.STATUS,
        IncidentChange.CONFIRMED,
        IncidentChange.ASSIGNED,
        IncidentChange.NOTE,
        IncidentChange.MERGED,
        IncidentChange.CAPTURE,
        IncidentChange.SOURCE_REMOVED,
    ],
)
def test_non_threat_changes_never_fire(change: IncidentChange) -> None:
    rule = make_rule(min_severity=Severity.LOW)
    event = make_event(
        change=change.value,
        previous_severity="low",
        severity="critical",
    )

    assert threshold_fires(rule, event) is False
    assert decision_kind(rule, event, MIDDAY_UTC) is None


def test_disabled_rule_never_fires() -> None:
    rule = make_rule(enabled=False)
    event = make_event(change="created", severity="critical")

    assert threshold_fires(rule, event) is False


def test_v1_created_payload_fires_only_with_created_event_type() -> None:
    vip_id = uuid.uuid4()
    rule = make_rule(min_severity=Severity.HIGH)
    event = parse_incident_event(
        {
            "incident_id": str(uuid.uuid4()),
            "item_id": str(uuid.uuid4()),
            "severity": "high",
            "risk_score": 0.8,
            "vip_ids": [str(vip_id)],
        }
    )

    assert event.previous_severity is None
    assert event.change is None
    assert threshold_fires(rule, event, "incident.created") is True
    assert threshold_fires(rule, event, "incident.updated") is False
    assert threshold_fires(rule, event) is False


def test_vip_scope_match_requires_scope_id_in_event() -> None:
    vip_id = uuid.uuid4()
    other_id = uuid.uuid4()
    rule = make_rule(scope=AlertScope.VIP, scope_id=vip_id)
    event = make_event(vip_ids=[str(other_id), str(vip_id)])

    assert vip_scope_match(rule, event) == [vip_id]
    assert vip_scope_match(rule, make_event(vip_ids=[str(other_id)])) == []


QUIET_RULE_KWARGS: dict[str, Any] = {
    "quiet_hours": {"start": "22:00", "end": "06:00"},
    "timezone": "Asia/Kolkata",
}


@pytest.mark.parametrize(
    ("moment", "expected"),
    [
        ("2026-10-13T18:00:00+00:00", True),
        ("2026-10-13T20:30:00+00:00", True),
        ("2026-10-13T06:30:00+00:00", False),
        ("2026-10-13T16:30:00+00:00", True),
        ("2026-10-13T16:29:59+00:00", False),
        ("2026-10-13T00:30:00+00:00", False),
    ],
)
def test_quiet_hours_cross_midnight_in_rule_timezone(moment: str, expected: bool) -> None:
    rule = make_rule(**QUIET_RULE_KWARGS)

    assert is_in_quiet_hours(rule, datetime.fromisoformat(moment)) is expected


@pytest.mark.parametrize(
    ("moment", "expected"),
    [
        ("2026-01-15T04:00:00+00:00", True),
        ("2026-01-15T15:00:00+00:00", False),
        ("2026-10-13T02:00:00+00:00", True),
    ],
)
def test_quiet_hours_in_non_utc_zone(moment: str, expected: bool) -> None:
    rule = make_rule(quiet_hours={"start": "22:00", "end": "06:00"}, timezone="America/New_York")

    assert is_in_quiet_hours(rule, datetime.fromisoformat(moment)) is expected


def test_quiet_hours_same_day_window() -> None:
    rule = make_rule(quiet_hours={"start": "09:00", "end": "17:00"}, timezone="UTC")

    assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 9, 0, tzinfo=UTC)) is True
    assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 17, 0, tzinfo=UTC)) is False
    assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 8, 59, tzinfo=UTC)) is False


@pytest.mark.parametrize(
    ("moment", "expected"),
    [
        ("2026-03-08T05:30:00+00:00", False),
        ("2026-03-08T06:30:00+00:00", True),
        ("2026-03-08T06:59:00+00:00", True),
        ("2026-03-08T07:00:00+00:00", True),
        ("2026-03-08T07:30:00+00:00", True),
        ("2026-03-08T08:00:00+00:00", False),
    ],
)
def test_quiet_hours_spring_forward_dst_transition(moment: str, expected: bool) -> None:
    rule = make_rule(quiet_hours={"start": "01:00", "end": "04:00"}, timezone="America/New_York")

    assert is_in_quiet_hours(rule, datetime.fromisoformat(moment)) is expected


def test_quiet_hours_start_equal_end_is_empty_window() -> None:
    rule = make_rule(quiet_hours={"start": "22:00", "end": "22:00"}, timezone="UTC")

    assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 22, 0, tzinfo=UTC)) is False
    assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 12, 0, tzinfo=UTC)) is False
    assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 0, 0, tzinfo=UTC)) is False


@pytest.mark.parametrize(
    "quiet_hours",
    [
        "not-a-dict",
        ["22:00", "06:00"],
        {"start": "25:00", "end": "06:00"},
        {"start": "22:00"},
        {"start": 22, "end": "06:00"},
    ],
)
def test_malformed_quiet_hours_fails_open_with_warning(
    quiet_hours: Any, caplog: pytest.LogCaptureFixture, stdlib_structlog: None
) -> None:
    rule = make_rule(quiet_hours=quiet_hours, timezone="Asia/Kolkata")

    with caplog.at_level(logging.WARNING):
        assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 18, 0, tzinfo=UTC)) is False

    warnings = [record for record in caplog.records if "alert_quiet_hours_malformed" in record.getMessage()]
    assert len(warnings) == 1


def test_malformed_timezone_warns_once_per_name(
    caplog: pytest.LogCaptureFixture, stdlib_structlog: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rules_module, "_warned_timezones", set())
    rule = make_rule(quiet_hours={"start": "22:00", "end": "06:00"}, timezone="Not/AZone")
    other = make_rule(quiet_hours={"start": "22:00", "end": "06:00"}, timezone="Also/Bad")

    with caplog.at_level(logging.WARNING):
        assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 12, 0, tzinfo=UTC)) is False
        assert is_in_quiet_hours(rule, datetime(2026, 10, 13, 13, 0, tzinfo=UTC)) is False

    warnings = [record for record in caplog.records if "alert_rule_timezone_malformed" in record.getMessage()]
    assert len(warnings) == 1

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        assert is_in_quiet_hours(other, datetime(2026, 10, 13, 12, 0, tzinfo=UTC)) is False

    warnings = [record for record in caplog.records if "alert_rule_timezone_malformed" in record.getMessage()]
    assert len(warnings) == 1


def test_critical_inside_quiet_hours_is_immediate() -> None:
    rule = make_rule(**QUIET_RULE_KWARGS)
    event = make_event(change="created", severity="critical")
    inside = datetime(2026, 10, 13, 18, 0, tzinfo=UTC)

    assert decision_kind(rule, event, inside) is not None
    assert decision_kind(rule, event, inside).value == "immediate"


def test_non_critical_inside_quiet_hours_is_digest() -> None:
    rule = make_rule(**QUIET_RULE_KWARGS)
    event = make_event(change="created", severity="high")
    inside = datetime(2026, 10, 13, 18, 0, tzinfo=UTC)

    kind = decision_kind(rule, event, inside)
    assert kind is not None
    assert kind.value == "digest"


@pytest.mark.parametrize(
    ("severity", "expected_kind"),
    [
        ("medium", "digest"),
        ("high", "immediate"),
        ("critical", "immediate"),
    ],
)
def test_digest_severities_outside_quiet_hours(severity: str, expected_kind: str) -> None:
    rule = make_rule(min_severity=Severity.LOW, digest_severities=["medium", "critical"])
    event = make_event(change="created", severity=severity)

    kind = decision_kind(rule, event, MIDDAY_UTC)
    assert kind is not None
    assert kind.value == expected_kind


def test_evaluate_rule_returns_one_decision_per_matched_vip() -> None:
    first, second = uuid.uuid4(), uuid.uuid4()
    rule = make_rule(min_severity=Severity.HIGH)
    event = make_event(change="created", severity="high", vip_ids=[str(first), str(second)])

    decisions = evaluate_rule(rule, event, matched_vips=[first, second, first], moment=MIDDAY_UTC)

    assert [decision.vip_id for decision in decisions] == [first, second]
    assert all(decision.kind.value == "immediate" for decision in decisions)


def _cleanup(engine: Engine, vip_ids: list[uuid.UUID], user_ids: list[uuid.UUID], rule_ids: list[uuid.UUID]) -> None:
    with Session(engine) as session:
        if rule_ids:
            session.execute(delete(AlertRule).where(AlertRule.id.in_(rule_ids)))
        if user_ids:
            session.execute(delete(AlertRule).where(AlertRule.scope_id.in_(user_ids)))
            session.execute(delete(UserVipScope).where(UserVipScope.user_id.in_(user_ids)))
            session.execute(delete(User).where(User.id.in_(user_ids)))
        if vip_ids:
            session.execute(delete(UserVipScope).where(UserVipScope.vip_id.in_(vip_ids)))
            session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
        session.commit()


@DB_REQUIRED
def test_user_scope_matching_mirrors_scoped_vip_ids(pg_engine: Engine) -> None:
    vip_ids: list[uuid.UUID] = []
    user_ids: list[uuid.UUID] = []
    rule_ids: list[uuid.UUID] = []
    try:
        with Session(pg_engine) as session:
            scoped_vip = VIP(name=f"Alert Scope VIP {uuid.uuid4().hex[:8]}")
            other_vip = VIP(name=f"Alert Scope Other {uuid.uuid4().hex[:8]}")
            session.add_all([scoped_vip, other_vip])
            session.flush()
            vip_ids = [scoped_vip.id, other_vip.id]

            analyst = User(
                email=f"scoped-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ANALYST,
            )
            unscoped = User(
                email=f"unscoped-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ANALYST,
            )
            inactive = User(
                email=f"inactive-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ANALYST,
                is_active=False,
            )
            lead = User(
                email=f"lead-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.LEAD,
            )
            scoped_lead = User(
                email=f"scoped-lead-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.LEAD,
            )
            admin = User(
                email=f"admin-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ADMIN,
            )
            session.add_all([analyst, unscoped, inactive, lead, scoped_lead, admin])
            analyst.slack_user_id = "U0ANALYST1"
            session.flush()
            user_ids = [analyst.id, unscoped.id, inactive.id, lead.id, scoped_lead.id, admin.id]
            session.add(UserVipScope(user_id=analyst.id, vip_id=scoped_vip.id))
            session.add(UserVipScope(user_id=inactive.id, vip_id=scoped_vip.id))
            session.add(UserVipScope(user_id=scoped_lead.id, vip_id=scoped_vip.id))

            rules: dict[str, AlertRule] = {}
            for key, user in (
                ("scoped", analyst),
                ("unscoped", unscoped),
                ("inactive", inactive),
                ("lead", lead),
                ("scoped_lead", scoped_lead),
                ("admin", admin),
            ):
                rule = AlertRule(
                    scope=AlertScope.USER,
                    scope_id=user.id,
                    min_severity=Severity.LOW,
                    enabled=True,
                    channels=["email", "slack"] if key == "scoped" else [],
                    recipients=[{"channel": "email", "address": "explicit-other@example.test"}]
                    if key == "scoped"
                    else [],
                )
                session.add(rule)
                rules[key] = rule
            session.flush()
            rule_ids = [rule.id for rule in rules.values()]
            session.commit()

            event = make_event(
                change="created",
                severity="low",
                vip_ids=[str(scoped_vip.id), str(other_vip.id)],
            )
            assert matched_vip_ids(session, rules["scoped"], event) == [scoped_vip.id]
            assert matched_vip_ids(session, rules["unscoped"], event) == []
            assert matched_vip_ids(session, rules["inactive"], event) == []
            assert matched_vip_ids(session, rules["lead"], event) == []
            assert matched_vip_ids(session, rules["scoped_lead"], event) == [scoped_vip.id]
            assert matched_vip_ids(session, rules["admin"], event) == [scoped_vip.id, other_vip.id]

            scoped_rule = rules["scoped"]
            assert recipients_for_rule(session, scoped_rule) == [
                (AlertChannel.EMAIL, analyst.email),
                (AlertChannel.SLACK, "U0ANALYST1"),
            ]
    finally:
        _cleanup(pg_engine, vip_ids, user_ids, rule_ids)


def test_recipients_for_rule_parses_json() -> None:
    rule = make_rule(
        recipients=[
            {"channel": "email", "address": "team@example.test"},
            {"channel": "slack", "address": "C0123"},
            {"channel": "pigeon", "address": "rooftop"},
            {"channel": "email", "address": "team@example.test"},
            {"address": "missing-channel@example.test"},
        ]
    )

    assert recipients_for_rule(cast(Session, None), rule) == [
        (AlertChannel.EMAIL, "team@example.test"),
        (AlertChannel.SLACK, "C0123"),
    ]
