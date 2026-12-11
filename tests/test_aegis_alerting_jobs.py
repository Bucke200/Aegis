"""Alerting scheduler job tests (Postgres)."""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
import structlog
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

import aegis.alerting.jobs as jobs_module
from aegis.alerting.ack import acknowledge_alert
from aegis.alerting.jobs import digest_boundary_before, escalate_alerts, send_daily_digests, send_hourly_digests
from aegis.common.jobs import JOBS
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    AlertScope,
    DigestInterval,
    Severity,
    UserRole,
)
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule, AuditLog, User, UserVipScope
from aegis.common.models.reference import VIP
from aegis.common.scheduler import Every

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

BASE = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


@pytest.fixture
def stdlib_structlog(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    previous = structlog.get_config()
    structlog.configure(
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.make_filtering_bound_logger(logging.DEBUG),
        cache_logger_on_first_use=False,
    )
    monkeypatch.setattr(jobs_module, "_log", structlog.get_logger("alerting.jobs"))
    try:
        yield
    finally:
        structlog.configure(**previous)


class Fixture:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.vip_ids: list[uuid.UUID] = []
        self.user_ids: list[uuid.UUID] = []
        self.rule_ids: list[uuid.UUID] = []
        self.alert_ids: list[uuid.UUID] = []
        self.recipients: list[str] = []

    def cleanup(self) -> None:
        with Session(self.engine) as session:
            session.rollback()
            if self.recipients:
                session.execute(delete(AlertDelivery).where(AlertDelivery.recipient.in_(self.recipients)))
            if self.alert_ids:
                audits = list(
                    session.execute(
                        select(AuditLog.id).where(AuditLog.target.in_([str(value) for value in self.alert_ids]))
                    ).scalars()
                )
                if audits:
                    session.execute(delete(AuditLog).where(AuditLog.id.in_(audits)))
                session.execute(delete(Alert).where(Alert.id.in_(self.alert_ids)))
            if self.rule_ids:
                session.execute(delete(Alert).where(Alert.rule_id.in_(self.rule_ids)))
                session.execute(delete(AlertRule).where(AlertRule.id.in_(self.rule_ids)))
            if self.user_ids:
                session.execute(delete(UserVipScope).where(UserVipScope.user_id.in_(self.user_ids)))
                session.execute(delete(User).where(User.id.in_(self.user_ids)))
            if self.vip_ids:
                session.execute(delete(Alert).where(Alert.vip_id.in_(self.vip_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.vip_id.in_(self.vip_ids)))
                session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
            session.commit()

    def make_vip(self, session: Session) -> VIP:
        vip = VIP(name=f"Jobs VIP {uuid.uuid4().hex[:8]}")
        session.add(vip)
        session.flush()
        self.vip_ids.append(vip.id)
        return vip

    def make_rule(
        self,
        session: Session,
        vip_id: uuid.UUID,
        *,
        escalation_after: int | None = None,
        secondary: str | None = None,
        interval: DigestInterval | None = DigestInterval.HOURLY,
        timezone_name: str = "UTC",
        recipients: list[dict] | None = None,
        enabled: bool = True,
    ) -> AlertRule:
        rule = AlertRule(
            scope=AlertScope.VIP,
            scope_id=vip_id,
            min_severity=Severity.LOW,
            enabled=enabled,
            escalation_after=escalation_after,
            secondary_recipient=secondary,
            digest_interval=interval,
            timezone=timezone_name,
            recipients=recipients or [],
        )
        session.add(rule)
        session.flush()
        self.rule_ids.append(rule.id)
        return rule

    def make_alert(
        self,
        session: Session,
        *,
        rule_id: uuid.UUID | None,
        vip_id: uuid.UUID | None = None,
        kind: AlertKind = AlertKind.IMMEDIATE,
        severity: Severity = Severity.CRITICAL,
        created_at: datetime = BASE,
        incident_ids: list[uuid.UUID] | None = None,
    ) -> Alert:
        alert = Alert(
            rule_id=rule_id,
            incident_ids=incident_ids if incident_ids is not None else [uuid.uuid4()],
            group_key=f"test-jobs-{uuid.uuid4().hex}",
            vip_id=vip_id,
            severity=severity,
            threat_type="violent_threat",
            kind=kind,
            created_at=created_at,
        )
        session.add(alert)
        session.flush()
        self.alert_ids.append(alert.id)
        return alert


def _deliveries_for_recipient(engine: Engine, recipient: str) -> list[AlertDelivery]:
    with Session(engine) as session:
        rows = list(
            session.execute(
                select(AlertDelivery).where(AlertDelivery.recipient == recipient).order_by(AlertDelivery.id)
            ).scalars()
        )
        for row in rows:
            session.expunge(row)
        return rows


def _load_alert(engine: Engine, alert_id: uuid.UUID) -> Alert:
    with Session(engine) as session:
        row = session.get(Alert, alert_id)
        assert row is not None
        session.expunge(row)
        return row


def test_registry_contains_alerting_jobs() -> None:
    by_name = {job.name: job for job in JOBS}
    assert by_name["alerting.escalate"].target == "aegis.alerting.jobs.escalate_alerts"
    assert by_name["alerting.digest_hourly"].target == "aegis.alerting.jobs.send_hourly_digests"
    assert by_name["alerting.digest_daily"].target == "aegis.alerting.jobs.send_daily_digests"
    for name in ("alerting.escalate", "alerting.digest_hourly", "alerting.digest_daily"):
        schedule = by_name[name].schedule
        assert isinstance(schedule, Every)
        assert schedule.seconds == 60


def test_digest_boundary_timezone_edges() -> None:
    kolkata_now = datetime(2026, 12, 11, 3, 35, tzinfo=UTC)
    assert digest_boundary_before(kolkata_now, "Asia/Kolkata", DigestInterval.DAILY) == datetime(
        2026, 12, 11, 3, 30, tzinfo=UTC
    )
    assert digest_boundary_before(kolkata_now, "Asia/Kolkata", DigestInterval.HOURLY) == kolkata_now
    before = datetime(2026, 12, 11, 3, 34, tzinfo=UTC)
    assert digest_boundary_before(before, "Asia/Kolkata", DigestInterval.HOURLY) == datetime(
        2026, 12, 11, 2, 35, tzinfo=UTC
    )
    assert digest_boundary_before(BASE, "UTC", DigestInterval.HOURLY) == BASE.replace(minute=5) - timedelta(hours=1)
    assert digest_boundary_before(BASE.replace(hour=8, minute=59), "UTC", DigestInterval.DAILY) == datetime(
        2026, 12, 10, 9, 0, tzinfo=UTC
    )


@DB_REQUIRED
def test_escalation_fires_exactly_once(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    secondary = f"secondary-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(secondary)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(session, vip.id, escalation_after=10, secondary=f"email:{secondary}")
            alert = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                created_at=BASE - timedelta(minutes=11),
            )
            session.add(
                AlertDelivery(
                    alert_id=alert.id,
                    channel=AlertChannel.EMAIL,
                    recipient="team@example.test",
                    kind=AlertDeliveryKind.INITIAL,
                    rendered={"title": "stored critical", "alert_id": str(alert.id)},
                )
            )
            session.commit()
            alert_id = alert.id

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE) == 1
            session.commit()
            assert escalate_alerts(session, now=BASE + timedelta(minutes=5)) == 0
            session.commit()

        assert _load_alert(pg_engine, alert_id).escalated_at == BASE
        deliveries = _deliveries_for_recipient(pg_engine, secondary)
        assert len(deliveries) == 1
        assert deliveries[0].kind is AlertDeliveryKind.ESCALATION
        assert deliveries[0].alert_id == alert_id
        assert deliveries[0].channel is AlertChannel.EMAIL
        assert deliveries[0].rendered == {"title": "stored critical", "alert_id": str(alert_id)}
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_escalation_uses_latest_sent_render(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    secondary = f"secondary-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(secondary)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary=f"email:{secondary}")
            alert = fixture.make_alert(session, rule_id=rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=5))
            session.add(
                AlertDelivery(
                    alert_id=alert.id,
                    channel=AlertChannel.EMAIL,
                    recipient="team@example.test",
                    kind=AlertDeliveryKind.INITIAL,
                    status=AlertDeliveryStatus.SENT,
                    sent_at=BASE - timedelta(minutes=4),
                    rendered={"title": "[high] earlier threat", "severity": "high", "alert_id": str(alert.id)},
                )
            )
            session.add(
                AlertDelivery(
                    alert_id=alert.id,
                    channel=AlertChannel.EMAIL,
                    recipient="team@example.test",
                    kind=AlertDeliveryKind.UPDATE,
                    status=AlertDeliveryStatus.SENT,
                    sent_at=BASE - timedelta(minutes=3),
                    rendered={"title": "[critical] later threat", "severity": "critical", "alert_id": str(alert.id)},
                )
            )
            session.commit()
            alert_id = alert.id

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE) == 1
            session.commit()
        deliveries = _deliveries_for_recipient(pg_engine, secondary)
        assert len(deliveries) == 1
        assert deliveries[0].rendered == {
            "title": "[critical] later threat",
            "severity": "critical",
            "alert_id": str(alert_id),
        }
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_escalation_poisoned_alert_is_terminal_and_does_not_block(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    secondary = f"good-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(secondary)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            bad_rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary="not-a-recipient")
            poisoned = fixture.make_alert(
                session, rule_id=bad_rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=10)
            )
            missing_rule = fixture.make_alert(
                session, rule_id=None, vip_id=vip.id, created_at=BASE - timedelta(minutes=9)
            )
            good_rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary=f"email:{secondary}")
            good = fixture.make_alert(
                session, rule_id=good_rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=8)
            )
            session.commit()
            poisoned_id, missing_id, good_id = poisoned.id, missing_rule.id, good.id

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE, default_minutes=1) == 1
            session.commit()
            assert escalate_alerts(session, now=BASE + timedelta(minutes=1), default_minutes=1) == 0
            session.commit()
        assert _load_alert(pg_engine, poisoned_id).escalated_at == BASE
        assert _load_alert(pg_engine, missing_id).escalated_at == BASE
        assert _load_alert(pg_engine, good_id).escalated_at == BASE
        assert len(_deliveries_for_recipient(pg_engine, secondary)) == 1
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_escalation_unexpected_failure_retries_next_tick(pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = Fixture(pg_engine)
    secondary = f"good-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(secondary)
    original = jobs_module._stored_rendered
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            bad_rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary=f"email:{secondary}")
            bad = fixture.make_alert(
                session, rule_id=bad_rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=10)
            )
            good_rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary=f"email:{secondary}")
            good = fixture.make_alert(
                session, rule_id=good_rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=8)
            )
            session.commit()
            bad_id, good_id = bad.id, good.id

        def flaky_rendered(session: Session, alert: Alert, dashboard_base_url: str) -> dict:
            if alert.id == bad_id:
                raise RuntimeError("render exploded")
            return original(session, alert, dashboard_base_url)

        monkeypatch.setattr(jobs_module, "_stored_rendered", flaky_rendered)
        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE) == 1
            session.commit()
        assert _load_alert(pg_engine, bad_id).escalated_at is None
        assert _load_alert(pg_engine, good_id).escalated_at == BASE
        assert len(_deliveries_for_recipient(pg_engine, secondary)) == 1
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_escalation_not_before_due_and_default_minutes(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    secondary = f"secondary-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(secondary)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(session, vip.id, escalation_after=None, secondary=f"email:{secondary}")
            fixture.make_alert(session, rule_id=rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=2))
            rule10 = fixture.make_rule(session, vip.id, escalation_after=10, secondary=f"email:{secondary}")
            fixture.make_alert(session, rule_id=rule10.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=2))
            session.commit()

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE, default_minutes=1) == 1
            session.commit()
        assert len(_deliveries_for_recipient(pg_engine, secondary)) == 1
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_acknowledgement_stops_escalation(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    secondary = f"secondary-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(secondary)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            user = User(
                email=f"acker-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ANALYST,
                slack_user_id="U_ACKER",
            )
            session.add(user)
            session.flush()
            fixture.user_ids.append(user.id)
            rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary=f"email:{secondary}")
            api_alert = fixture.make_alert(
                session, rule_id=rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=5)
            )
            slack_alert = fixture.make_alert(
                session, rule_id=rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=5)
            )
            session.commit()
            acknowledge_alert(session, api_alert.id, user.id, source="api")
            acknowledge_alert(session, slack_alert.id, user.id, source="slack", slack_user_id="U_ACKER")
            session.commit()

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE) == 0
            session.commit()
        assert _deliveries_for_recipient(pg_engine, secondary) == []
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_escalation_slack_secondary_and_ignores_non_critical(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    fixture.recipients.append("U_SECONDARY")
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(session, vip.id, escalation_after=1, secondary="slack:U_SECONDARY")
            fixture.make_alert(session, rule_id=rule.id, vip_id=vip.id, created_at=BASE - timedelta(minutes=5))
            fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                severity=Severity.HIGH,
                created_at=BASE - timedelta(minutes=5),
            )
            fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                created_at=BASE - timedelta(minutes=5),
            )
            session.commit()

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE) == 1
            session.commit()
        deliveries = _deliveries_for_recipient(pg_engine, "U_SECONDARY")
        assert len(deliveries) == 1
        assert deliveries[0].channel is AlertChannel.SLACK
    finally:
        fixture.cleanup()


def test_malformed_timezone_warns_once_per_name(
    caplog: pytest.LogCaptureFixture,
    stdlib_structlog: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(jobs_module, "_warned_timezones", set())
    with caplog.at_level(logging.WARNING):
        digest_boundary_before(BASE, "Not/AZone", DigestInterval.HOURLY)
        digest_boundary_before(BASE, "Not/AZone", DigestInterval.DAILY)

    warnings = [record for record in caplog.records if "alert_rule_timezone_malformed" in record.getMessage()]
    assert len(warnings) == 1

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        digest_boundary_before(BASE, "Also/Bad", DigestInterval.HOURLY)

    warnings = [record for record in caplog.records if "alert_rule_timezone_malformed" in record.getMessage()]
    assert len(warnings) == 1


@DB_REQUIRED
def test_escalation_ignores_secondary_for_user_rules(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    external = f"external-{uuid.uuid4().hex[:8]}@example.test"
    owner_email = f"owner-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.extend([external, owner_email])
    try:
        with Session(pg_engine) as session:
            owner = User(
                email=owner_email,
                password_hash="x",
                role=UserRole.ANALYST,
            )
            session.add(owner)
            session.flush()
            fixture.user_ids.append(owner.id)
            rule = AlertRule(
                scope=AlertScope.USER,
                scope_id=owner.id,
                min_severity=Severity.LOW,
                enabled=True,
                escalation_after=1,
                secondary_recipient=f"email:{external}",
                digest_interval=DigestInterval.HOURLY,
                timezone="UTC",
                recipients=[],
            )
            session.add(rule)
            session.flush()
            fixture.rule_ids.append(rule.id)
            alert = fixture.make_alert(session, rule_id=rule.id, created_at=BASE - timedelta(minutes=5))
            session.commit()
            alert_id = alert.id

        with Session(pg_engine) as session:
            assert escalate_alerts(session, now=BASE) == 1
            session.commit()

        assert _deliveries_for_recipient(pg_engine, external) == []
        owner_deliveries = _deliveries_for_recipient(pg_engine, owner_email)
        assert len(owner_deliveries) == 1
        assert owner_deliveries[0].kind is AlertDeliveryKind.ESCALATION
        assert owner_deliveries[0].alert_id == alert_id
        assert owner_deliveries[0].channel is AlertChannel.EMAIL
        assert _load_alert(pg_engine, alert_id).escalated_at == BASE
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_digest_without_recipients_closes_alerts_once(
    pg_engine: Engine,
    caplog: pytest.LogCaptureFixture,
    stdlib_structlog: None,
) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            owner = User(
                email=f"digest-owner-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ANALYST,
                is_active=False,
            )
            session.add(owner)
            session.flush()
            fixture.user_ids.append(owner.id)
            rule = AlertRule(
                scope=AlertScope.USER,
                scope_id=owner.id,
                min_severity=Severity.LOW,
                enabled=True,
                digest_interval=DigestInterval.HOURLY,
                timezone="UTC",
                recipients=[],
            )
            session.add(rule)
            session.flush()
            fixture.rule_ids.append(rule.id)
            alert = fixture.make_alert(
                session,
                rule_id=rule.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=BASE.replace(minute=3),
            )
            session.commit()
            alert_id = alert.id
            rule_id = rule.id

        run_time = BASE.replace(minute=6)
        with caplog.at_level(logging.WARNING), Session(pg_engine) as session:
            assert send_hourly_digests(session, now=run_time) == 0
            session.commit()
        assert _load_alert(pg_engine, alert_id).digest_sent_at == run_time
        warnings = [record for record in caplog.records if "alert_digest_closed_no_recipients" in record.getMessage()]
        assert len(warnings) == 1
        assert str(rule_id) in warnings[0].getMessage()

        caplog.clear()
        with caplog.at_level(logging.WARNING), Session(pg_engine) as session:
            assert send_hourly_digests(session, now=run_time + timedelta(minutes=10)) == 0
            session.commit()
        assert not [record for record in caplog.records if "alert_digest_closed_no_recipients" in record.getMessage()]
        assert _load_alert(pg_engine, alert_id).digest_sent_at == run_time
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_hourly_digest_bundles_per_recipient_and_waits_for_next_period(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    email_recipient = f"digest-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.extend([email_recipient, "C_DIGEST"])
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(
                session,
                vip.id,
                interval=DigestInterval.HOURLY,
                recipients=[
                    {"channel": "email", "address": email_recipient},
                    {"channel": "slack", "address": "C_DIGEST"},
                ],
            )
            first = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=BASE.replace(minute=3),
            )
            second = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.MEDIUM,
                created_at=BASE.replace(minute=4),
            )
            fresh = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=BASE.replace(minute=5, second=30),
            )
            session.commit()
            alert_ids = [first.id, second.id]
            fresh_id = fresh.id
            rule_id = rule.id

        run_time = BASE.replace(minute=6)
        with Session(pg_engine) as session:
            assert send_hourly_digests(session, now=run_time) == 2
            session.commit()

        for recipient in (email_recipient, "C_DIGEST"):
            deliveries = _deliveries_for_recipient(pg_engine, recipient)
            assert len(deliveries) == 1
            delivery = deliveries[0]
            assert delivery.alert_id is None
            assert delivery.kind is AlertDeliveryKind.DIGEST
            assert delivery.rendered is not None
            assert delivery.rendered["alert_ids"] == [str(value) for value in alert_ids]
            assert delivery.rendered["count"] == 2
            assert len(delivery.rendered["alerts"]) == 2
        assert _load_alert(pg_engine, alert_ids[0]).digest_sent_at == run_time
        assert _load_alert(pg_engine, alert_ids[1]).digest_sent_at == run_time
        assert _load_alert(pg_engine, fresh_id).digest_sent_at is None

        with Session(pg_engine) as session:
            assert send_hourly_digests(session, now=run_time + timedelta(minutes=10)) == 0
            session.commit()
            assert send_hourly_digests(session, now=BASE.replace(hour=13, minute=6)) == 2
            session.commit()
        assert _load_alert(pg_engine, fresh_id).digest_sent_at is not None
        fresh_deliveries = _deliveries_for_recipient(pg_engine, email_recipient)
        assert len(fresh_deliveries) == 2
        assert [str(fresh_id)] in [d.rendered["alert_ids"] for d in fresh_deliveries if d.rendered is not None]
        assert rule_id is not None
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_daily_digest_kolkata_boundary(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    recipient = f"daily-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(recipient)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(
                session,
                vip.id,
                interval=DigestInterval.DAILY,
                timezone_name="Asia/Kolkata",
                recipients=[{"channel": "email", "address": recipient}],
            )
            early = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=datetime(2026, 12, 11, 3, 0, tzinfo=UTC),
            )
            later = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=datetime(2026, 12, 11, 3, 40, tzinfo=UTC),
            )
            session.commit()
            early_id = early.id
            later_id = later.id

        run_time = datetime(2026, 12, 11, 3, 35, tzinfo=UTC)
        with Session(pg_engine) as session:
            assert send_daily_digests(session, now=run_time) == 1
            session.commit()
        deliveries = _deliveries_for_recipient(pg_engine, recipient)
        assert len(deliveries) == 1
        assert deliveries[0].rendered["alert_ids"] == [str(early_id)]
        assert _load_alert(pg_engine, early_id).digest_sent_at == run_time
        assert _load_alert(pg_engine, later_id).digest_sent_at is None
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_digest_null_interval_hourly_and_disabled_rule_bundles(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    recipient = f"nullint-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.append(recipient)
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            rule = fixture.make_rule(
                session,
                vip.id,
                interval=None,
                enabled=False,
                recipients=[{"channel": "email", "address": recipient}],
            )
            alert = fixture.make_alert(
                session,
                rule_id=rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.MEDIUM,
                created_at=BASE.replace(minute=3),
            )
            session.commit()
            alert_id = alert.id

        with Session(pg_engine) as session:
            assert send_daily_digests(session, now=BASE.replace(minute=6)) == 0
            session.commit()
            assert _load_alert(pg_engine, alert_id).digest_sent_at is None
            assert send_hourly_digests(session, now=BASE.replace(minute=6)) == 1
            session.commit()
        assert _load_alert(pg_engine, alert_id).digest_sent_at is not None
        assert len(_deliveries_for_recipient(pg_engine, recipient)) == 1
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_deleted_rule_digest_closes_without_delivery(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            alert = fixture.make_alert(
                session,
                rule_id=None,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=BASE.replace(minute=3),
            )
            session.commit()
            alert_id = alert.id

        with Session(pg_engine) as session:
            assert send_hourly_digests(session, now=BASE.replace(minute=6)) == 0
            session.commit()
        assert _load_alert(pg_engine, alert_id).digest_sent_at == BASE.replace(minute=6)
        with Session(pg_engine) as session:
            count = session.execute(select(AlertDelivery).where(AlertDelivery.alert_id == alert_id)).scalars().all()
        assert count == []
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_digest_one_bad_rule_does_not_block_other_rule(pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = Fixture(pg_engine)
    bad_recipient = f"bad-{uuid.uuid4().hex[:8]}@example.test"
    good_recipient = f"good-{uuid.uuid4().hex[:8]}@example.test"
    fixture.recipients.extend([bad_recipient, good_recipient])
    original_render = jobs_module.render_alert
    try:
        with Session(pg_engine) as session:
            vip = fixture.make_vip(session)
            bad_rule = fixture.make_rule(
                session,
                vip.id,
                interval=DigestInterval.HOURLY,
                recipients=[{"channel": "email", "address": bad_recipient}],
            )
            bad_alert = fixture.make_alert(
                session,
                rule_id=bad_rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=BASE.replace(minute=3),
            )
            good_rule = fixture.make_rule(
                session,
                vip.id,
                interval=DigestInterval.HOURLY,
                recipients=[{"channel": "email", "address": good_recipient}],
            )
            good_alert = fixture.make_alert(
                session,
                rule_id=good_rule.id,
                vip_id=vip.id,
                kind=AlertKind.DIGEST,
                severity=Severity.HIGH,
                created_at=BASE.replace(minute=4),
            )
            session.commit()
            bad_alert_id, good_alert_id = bad_alert.id, good_alert.id

        def flaky_render(session: Session, incident_id: uuid.UUID, alert: Alert, *, dashboard_base_url: str) -> dict:
            if alert.id == bad_alert_id:
                raise RuntimeError("digest render exploded")
            return original_render(session, incident_id, alert, dashboard_base_url=dashboard_base_url)

        monkeypatch.setattr(jobs_module, "render_alert", flaky_render)
        with Session(pg_engine) as session:
            assert send_hourly_digests(session, now=BASE.replace(minute=6)) == 1
            session.commit()
        assert _deliveries_for_recipient(pg_engine, bad_recipient) == []
        assert len(_deliveries_for_recipient(pg_engine, good_recipient)) == 1
        assert _load_alert(pg_engine, bad_alert_id).digest_sent_at is None
        assert _load_alert(pg_engine, good_alert_id).digest_sent_at == BASE.replace(minute=6)
    finally:
        fixture.cleanup()
