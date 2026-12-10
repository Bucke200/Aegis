"""Alerting service integration tests.

These run only when the disposable test services are configured. Database
rows are removed in ``finally`` blocks so repeated runs stay isolated.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from aegis.alerting.service import AlertingService, process_event
from aegis.common.events import IncidentChange, build_incident_event
from aegis.common.messaging import MessageContext, QueueConsumer, broker_channel
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    AlertDeliveryStatus,
    AlertScope,
    DiscoveredVia,
    IncidentSubject,
    ItemType,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import (
    Alert,
    AlertDelivery,
    AlertRule,
    Outbox,
    ProcessedEvent,
    User,
    UserVipScope,
)
from aegis.common.models.reference import VIP
from aegis.common.outbox import INCIDENT_CREATED, enqueue
from aegis.common.topology import ALERTING_INCIDENTS_QUEUE, QUORUM, declare_topology
from aegis.pipeline.outbox_publisher import publish_once

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)
STACK_REQUIRED = pytest.mark.skipif(
    not (os.environ.get("AEGIS_TEST_DATABASE_URL") and os.environ.get("AEGIS_TEST_RABBITMQ_URL")),
    reason="AEGIS_TEST_DATABASE_URL and AEGIS_TEST_RABBITMQ_URL are required",
)


class Fixture:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.vip_ids: list[uuid.UUID] = []
        self.user_ids: list[uuid.UUID] = []
        self.rule_ids: list[uuid.UUID] = []
        self.incident_ids: list[uuid.UUID] = []
        self.item_ids: list[uuid.UUID] = []
        self.account_ids: list[uuid.UUID] = []
        self.outbox_ids: list[uuid.UUID] = []
        self.event_ids: list[str] = []

    def cleanup(self) -> None:
        with Session(self.engine) as session:
            session.rollback()
            if self.event_ids:
                session.execute(
                    delete(ProcessedEvent).where(
                        ProcessedEvent.consumer == "alerting",
                        ProcessedEvent.event_id.in_(self.event_ids),
                    )
                )
            if self.outbox_ids:
                session.execute(delete(Outbox).where(Outbox.id.in_(self.outbox_ids)))
            if self.rule_ids:
                session.execute(delete(Alert).where(Alert.rule_id.in_(self.rule_ids)))
                session.execute(delete(AlertRule).where(AlertRule.id.in_(self.rule_ids)))
            if self.user_ids:
                session.execute(delete(AlertRule).where(AlertRule.scope_id.in_(self.user_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.user_id.in_(self.user_ids)))
                session.execute(delete(User).where(User.id.in_(self.user_ids)))
            if self.incident_ids:
                session.execute(delete(IncidentVip).where(IncidentVip.incident_id.in_(self.incident_ids)))
                session.execute(delete(Incident).where(Incident.id.in_(self.incident_ids)))
            if self.item_ids:
                session.execute(delete(Item).where(Item.id.in_(self.item_ids)))
            if self.account_ids:
                session.execute(delete(Account).where(Account.id.in_(self.account_ids)))
            if self.vip_ids:
                session.execute(delete(Alert).where(Alert.vip_id.in_(self.vip_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.vip_id.in_(self.vip_ids)))
                session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
            session.commit()


def _make_incident(fixture: Fixture, session: Session, *, severity: Severity) -> tuple[Incident, dict]:
    vip = VIP(name=f"Alert Integration VIP {uuid.uuid4().hex[:8]}")
    session.add(vip)
    session.flush()
    fixture.vip_ids.append(vip.id)
    account = Account(
        source=Source.TELEGRAM,
        platform_account_id=uuid.uuid4().hex,
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    session.add(account)
    session.flush()
    fixture.account_ids.append(account.id)
    item = Item(
        source=Source.TELEGRAM,
        platform_item_id=uuid.uuid4().hex,
        dedup_key=uuid.uuid4().hex,
        account_id=account.id,
        item_type=ItemType.POST,
        text="a threatening message mentioning the protected person",
        collected_at=datetime(2026, 10, 13, 11, 0, tzinfo=UTC),
    )
    session.add(item)
    session.flush()
    fixture.item_ids.append(item.id)
    incident = Incident(
        subject_type=IncidentSubject.ITEM,
        item_id=item.id,
        source=Source.TELEGRAM,
        severity=severity,
        threat_types=["violent_threat"],
        explanation="High risk 0.81; signals: text_lexicon (0.90).",
        created_at=datetime(2026, 10, 13, 11, 5, tzinfo=UTC),
    )
    session.add(incident)
    session.flush()
    fixture.incident_ids.append(incident.id)
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip.id))
    session.flush()
    payload = build_incident_event(session, incident, IncidentChange.CREATED).model_dump(mode="json", by_alias=True)
    return incident, payload


def _make_vip_rule(session: Session, fixture: Fixture, vip_id: uuid.UUID) -> AlertRule:
    rule = AlertRule(
        scope=AlertScope.VIP,
        scope_id=vip_id,
        min_severity=Severity.HIGH,
        enabled=True,
        recipients=[{"channel": "email", "address": "team@example.test"}],
    )
    session.add(rule)
    session.flush()
    fixture.rule_ids.append(rule.id)
    return rule


def _make_item_incident(
    fixture: Fixture,
    session: Session,
    *,
    vip_id: uuid.UUID,
    account_id: uuid.UUID,
    severity: Severity,
) -> Incident:
    item = Item(
        source=Source.TELEGRAM,
        platform_item_id=uuid.uuid4().hex,
        dedup_key=uuid.uuid4().hex,
        account_id=account_id,
        item_type=ItemType.POST,
        text="a threatening message mentioning the protected person",
        collected_at=datetime(2026, 10, 13, 11, 0, tzinfo=UTC),
    )
    session.add(item)
    session.flush()
    fixture.item_ids.append(item.id)
    incident = Incident(
        subject_type=IncidentSubject.ITEM,
        item_id=item.id,
        source=Source.TELEGRAM,
        severity=severity,
        threat_types=["violent_threat"],
        explanation="High risk 0.81; signals: text_lexicon (0.90).",
        created_at=datetime(2026, 10, 13, 11, 5, tzinfo=UTC),
    )
    session.add(incident)
    session.flush()
    fixture.incident_ids.append(incident.id)
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
    session.flush()
    return incident


def _alert_count(engine: Engine, rule_id: uuid.UUID) -> int:
    with Session(engine) as session:
        return int(
            session.execute(select(func.count()).select_from(Alert).where(Alert.rule_id == rule_id)).scalar_one()
        )


def _pending_delivery_count(engine: Engine, rule_id: uuid.UUID) -> int:
    with Session(engine) as session:
        return int(
            session.execute(
                select(func.count())
                .select_from(AlertDelivery)
                .join(Alert, AlertDelivery.alert_id == Alert.id)
                .where(Alert.rule_id == rule_id, AlertDelivery.status == AlertDeliveryStatus.PENDING)
            ).scalar_one()
        )


@DB_REQUIRED
def test_duplicate_event_creates_one_alert(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    event_id = f"test-alert-duplicate-{uuid.uuid4().hex}"
    fixture.event_ids.append(event_id)
    try:
        with Session(pg_engine) as session:
            incident, payload = _make_incident(fixture, session, severity=Severity.HIGH)
            rule = _make_vip_rule(session, fixture, fixture.vip_ids[0])
            session.commit()
            rule_id = rule.id

        with Session(pg_engine) as session:
            first = process_event(
                session,
                payload,
                event_id=event_id,
                event_type=INCIDENT_CREATED,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
        with Session(pg_engine) as session:
            second = process_event(
                session,
                payload,
                event_id=event_id,
                event_type=INCIDENT_CREATED,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()

        assert first.duplicate is False
        assert len(first.alert_ids) == 1
        assert first.deliveries_created == 1
        assert second.duplicate is True
        assert second.alert_ids == []
        assert _alert_count(pg_engine, rule_id) == 1
        assert _pending_delivery_count(pg_engine, rule_id) == 1

        with Session(pg_engine) as session:
            rendered = session.execute(
                select(AlertDelivery.rendered).where(AlertDelivery.alert_id == first.alert_ids[0])
            ).scalar_one()
            assert rendered is not None
            assert rendered["dashboard_url"].endswith(f"/incidents/{payload['incident_id']}")
            assert rendered["snippet"] is not None
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_user_scope_without_vip_scope_never_matches(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            incident, payload = _make_incident(fixture, session, severity=Severity.HIGH)
            vip_id = fixture.vip_ids[0]
            users = {
                "unscoped": User(
                    email=f"unscoped-{uuid.uuid4().hex[:8]}@example.test",
                    password_hash="x",
                    role=UserRole.ANALYST,
                ),
                "scoped": User(
                    email=f"scoped-{uuid.uuid4().hex[:8]}@example.test",
                    password_hash="x",
                    role=UserRole.ANALYST,
                ),
                "lead_unscoped": User(
                    email=f"lead-unscoped-{uuid.uuid4().hex[:8]}@example.test",
                    password_hash="x",
                    role=UserRole.LEAD,
                ),
                "lead_scoped": User(
                    email=f"lead-scoped-{uuid.uuid4().hex[:8]}@example.test",
                    password_hash="x",
                    role=UserRole.LEAD,
                ),
                "admin": User(
                    email=f"admin-{uuid.uuid4().hex[:8]}@example.test",
                    password_hash="x",
                    role=UserRole.ADMIN,
                ),
            }
            session.add_all(users.values())
            session.flush()
            fixture.user_ids.extend(user.id for user in users.values())
            session.add(UserVipScope(user_id=users["scoped"].id, vip_id=vip_id))
            session.add(UserVipScope(user_id=users["lead_scoped"].id, vip_id=vip_id))
            rules = {
                key: AlertRule(
                    scope=AlertScope.USER,
                    scope_id=user.id,
                    min_severity=Severity.LOW,
                    enabled=True,
                )
                for key, user in users.items()
            }
            session.add_all(rules.values())
            session.flush()
            fixture.rule_ids.extend(rule.id for rule in rules.values())
            session.commit()
            rule_ids = {key: rule.id for key, rule in rules.items()}

        unscoped_event = f"test-alert-unscoped-{uuid.uuid4().hex}"
        fixture.event_ids.append(unscoped_event)
        with Session(pg_engine) as session:
            result = process_event(
                session,
                payload,
                event_id=unscoped_event,
                event_type=INCIDENT_CREATED,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
        assert _alert_count(pg_engine, rule_ids["unscoped"]) == 0
        assert _alert_count(pg_engine, rule_ids["scoped"]) == 1
        assert _alert_count(pg_engine, rule_ids["lead_unscoped"]) == 0
        assert _alert_count(pg_engine, rule_ids["lead_scoped"]) == 1
        assert _alert_count(pg_engine, rule_ids["admin"]) == 1
        with Session(pg_engine) as session:
            alert_rule_ids = list(
                session.execute(select(Alert.rule_id).where(Alert.rule_id.in_(list(rule_ids.values())))).scalars()
            )
        assert set(alert_rule_ids) == {rule_ids["scoped"], rule_ids["lead_scoped"], rule_ids["admin"]}
        assert len(result.alert_ids) == 3
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_v1_events_enrich_accounts_before_grouping(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            vip = VIP(name=f"Alert V1 VIP {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            fixture.vip_ids.append(vip.id)
            accounts = []
            for _ in range(2):
                account = Account(
                    source=Source.TELEGRAM,
                    platform_account_id=uuid.uuid4().hex,
                    discovered_via=DiscoveredVia.AUTHORED_ITEM,
                )
                session.add(account)
                session.flush()
                fixture.account_ids.append(account.id)
                accounts.append(account)
            incident_a = _make_item_incident(
                fixture, session, vip_id=vip.id, account_id=accounts[0].id, severity=Severity.HIGH
            )
            incident_b = _make_item_incident(
                fixture, session, vip_id=vip.id, account_id=accounts[1].id, severity=Severity.HIGH
            )
            rule = _make_vip_rule(session, fixture, vip.id)
            session.commit()
            vip_id = vip.id
            rule_id = rule.id
            account_ids = [account.id for account in accounts]
            incident_ids = [incident_a.id, incident_b.id]

        def v1_payload(incident_id: uuid.UUID) -> dict:
            return {
                "incident_id": str(incident_id),
                "severity": "high",
                "risk_score": 0.81,
                "vip_ids": [str(vip_id)],
            }

        headerless_event = f"test-alert-v1-headerless-{uuid.uuid4().hex}"
        fixture.event_ids.append(headerless_event)
        with Session(pg_engine) as session:
            headerless = process_event(
                session,
                v1_payload(incident_ids[0]),
                event_id=headerless_event,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
        assert headerless.alert_ids == []
        assert _alert_count(pg_engine, rule_id) == 0

        results = []
        for incident_id in incident_ids:
            event_id = f"test-alert-v1-{uuid.uuid4().hex}"
            fixture.event_ids.append(event_id)
            with Session(pg_engine) as session:
                result = process_event(
                    session,
                    v1_payload(incident_id),
                    event_id=event_id,
                    event_type=INCIDENT_CREATED,
                    dashboard_base_url="http://localhost:5173",
                )
                session.commit()
            results.append(result)

        assert _alert_count(pg_engine, rule_id) == 2
        assert results[0].alert_ids != results[1].alert_ids
        with Session(pg_engine) as session:
            alerts = list(
                session.execute(select(Alert).where(Alert.rule_id == rule_id).order_by(Alert.group_key)).scalars()
            )
        assert len(alerts) == 2
        assert alerts[0].group_key != alerts[1].group_key
        for alert in alerts:
            assert len(alert.incident_ids) == 1
            expected_account_id = account_ids[incident_ids.index(alert.incident_ids[0])]
            assert str(expected_account_id) in alert.group_key
            assert alert.group_key.endswith(":violent_threat")
        assert {str(account_id) for account_id in account_ids} == {alert.group_key.split(":")[1] for alert in alerts}
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_message_context_event_type_fires_a_v1_payload(pg_engine: Engine) -> None:
    """The outbox event_type header classifies a v1 payload; without it nothing fires."""

    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            incident, _ = _make_incident(fixture, session, severity=Severity.HIGH)
            rule = _make_vip_rule(session, fixture, fixture.vip_ids[0])
            session.commit()
            vip_id = fixture.vip_ids[0]
            incident_id = incident.id
            rule_id = rule.id

        payload = {
            "incident_id": str(incident_id),
            "severity": "high",
            "risk_score": 0.81,
            "vip_ids": [str(vip_id)],
        }

        headerless_event = f"test-alert-v1-no-header-{uuid.uuid4().hex}"
        fixture.event_ids.append(headerless_event)
        await AlertingService().handle(payload, MessageContext(event_id=headerless_event))
        assert _alert_count(pg_engine, rule_id) == 0

        header_event = f"test-alert-v1-header-{uuid.uuid4().hex}"
        fixture.event_ids.append(header_event)
        await AlertingService().handle(
            payload,
            MessageContext(event_id=header_event, event_type=INCIDENT_CREATED),
        )
        assert _alert_count(pg_engine, rule_id) == 1
    finally:
        fixture.cleanup()


@STACK_REQUIRED
async def test_outbox_event_produces_alert_within_five_seconds(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            incident, payload = _make_incident(fixture, session, severity=Severity.HIGH)
            rule = _make_vip_rule(session, fixture, fixture.vip_ids[0])
            outbox_row = enqueue(session, INCIDENT_CREATED, payload)
            session.flush()
            fixture.outbox_ids.append(outbox_row.id)
            fixture.event_ids.append(str(outbox_row.id))
            session.commit()
            rule_id = rule.id

        async with broker_channel(os.environ["AEGIS_TEST_RABBITMQ_URL"]) as channel:
            await declare_topology(channel)
            queue = await channel.declare_queue(ALERTING_INCIDENTS_QUEUE, durable=True, arguments=dict(QUORUM))
            await queue.purge()
            consumer = QueueConsumer(
                channel,
                ALERTING_INCIDENTS_QUEUE,
                AlertingService().handle,
                pass_message_context=True,
            )
            await consumer.start()
            try:
                started = time.monotonic()
                while time.monotonic() - started < 5.0:
                    await publish_once(channel)
                    if await asyncio.to_thread(_alert_count, pg_engine, rule_id) >= 1:
                        break
                    await asyncio.sleep(0.1)
                elapsed = time.monotonic() - started
                assert _alert_count(pg_engine, rule_id) == 1
                assert _pending_delivery_count(pg_engine, rule_id) == 1
                assert elapsed < 5.0, f"outbox to alert took {elapsed:.2f}s"
            finally:
                await queue.purge()
    finally:
        fixture.cleanup()
