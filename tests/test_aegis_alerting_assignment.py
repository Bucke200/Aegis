"""Assignment notice tests (Postgres)."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime

import pytest
import respx
from httpx import Response
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from aegis.alerting.channels.slack import SlackChannel
from aegis.alerting.service import process_event
from aegis.common.config import Settings
from aegis.common.events import IncidentChange, build_incident_event
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    AlertChannel,
    AlertKind,
    AlertScope,
    DiscoveredVia,
    IncidentSubject,
    ItemType,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule, ProcessedEvent, User, UserVipScope
from aegis.common.models.reference import VIP

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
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
            if self.rule_ids:
                session.execute(delete(Alert).where(Alert.rule_id.in_(self.rule_ids)))
                session.execute(delete(AlertRule).where(AlertRule.id.in_(self.rule_ids)))
            if self.user_ids:
                session.execute(delete(AlertRule).where(AlertRule.scope_id.in_(self.user_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.user_id.in_(self.user_ids)))
                session.execute(delete(User).where(User.id.in_(self.user_ids)))
            if self.incident_ids:
                session.execute(delete(IncidentVip).where(IncidentVip.incident_id.in_(self.incident_ids)))
                session.execute(delete(Alert).where(Alert.incident_ids.overlap(self.incident_ids)))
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

    def make_user(
        self,
        session: Session,
        *,
        role: UserRole = UserRole.ANALYST,
        slack_user_id: str | None = None,
        is_active: bool = True,
    ) -> User:
        user = User(
            email=f"assignee-{uuid.uuid4().hex[:8]}@example.test",
            password_hash="x",
            role=role,
            slack_user_id=slack_user_id,
            is_active=is_active,
        )
        session.add(user)
        session.flush()
        self.user_ids.append(user.id)
        return user

    def make_incident(
        self,
        session: Session,
        *,
        vip_ids: list[uuid.UUID],
        threat_types: list[str] | None = None,
        explanation: str | None = None,
        text: str | None = None,
    ) -> Incident:
        account = Account(
            source=Source.TELEGRAM,
            platform_account_id=uuid.uuid4().hex,
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        session.add(account)
        session.flush()
        self.account_ids.append(account.id)
        item = Item(
            source=Source.TELEGRAM,
            platform_item_id=uuid.uuid4().hex,
            dedup_key=uuid.uuid4().hex,
            account_id=account.id,
            item_type=ItemType.POST,
            text=text or "a threatening message",
            collected_at=datetime(2026, 10, 13, 11, 0, tzinfo=UTC),
        )
        session.add(item)
        session.flush()
        self.item_ids.append(item.id)
        incident = Incident(
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            source=Source.TELEGRAM,
            severity=Severity.HIGH,
            threat_types=threat_types or ["violent_threat"],
            explanation=explanation or "High risk threat.",
            created_at=datetime(2026, 10, 13, 11, 5, tzinfo=UTC),
        )
        session.add(incident)
        session.flush()
        self.incident_ids.append(incident.id)
        for vip_id in vip_ids:
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
        session.flush()
        return incident


def _assigned_payload(session: Session, incident: Incident, assignee_id: uuid.UUID) -> dict:
    event = build_incident_event(session, incident, IncidentChange.ASSIGNED, assignee_id=assignee_id)
    return event.model_dump(mode="json", by_alias=True)


@DB_REQUIRED
@respx.mock
async def test_assignment_notice_only_to_assignee_masked_to_assignee_scope(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    event_id = f"test-assignment-{uuid.uuid4().hex}"
    fixture.event_ids.append(event_id)
    try:
        with Session(pg_engine) as session:
            vip_a = VIP(name=f"Assign Vip A {uuid.uuid4().hex[:8]}")
            vip_b = VIP(name=f"Assign Vip B {uuid.uuid4().hex[:8]}")
            session.add_all([vip_a, vip_b])
            session.flush()
            fixture.vip_ids.extend([vip_a.id, vip_b.id])
            assignee = fixture.make_user(session, slack_user_id="U0ASSIGNEE")
            other = fixture.make_user(session)
            session.add(UserVipScope(user_id=assignee.id, vip_id=vip_a.id))
            rule = AlertRule(
                scope=AlertScope.VIP,
                scope_id=vip_a.id,
                min_severity=Severity.LOW,
                enabled=True,
                recipients=[{"channel": "email", "address": "rule-team@example.test"}],
            )
            session.add(rule)
            session.flush()
            fixture.rule_ids.append(rule.id)
            incident = fixture.make_incident(
                session,
                vip_ids=[vip_a.id, vip_b.id],
                explanation=f"Threat against {vip_a.name} and {vip_b.name}",
                text=f"message about {vip_b.name} call 9876543210 now",
            )
            payload = _assigned_payload(session, incident, assignee.id)
            session.commit()
            assignee_id = assignee.id
            vip_a_name = vip_a.name
            vip_b_name = vip_b.name
            assignee_email = assignee.email
            other_email = other.email

        with Session(pg_engine) as session:
            result = process_event(
                session,
                payload,
                event_id=event_id,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
        assert result.duplicate is False
        assert len(result.alert_ids) == 1
        assert result.deliveries_created == 2

        with Session(pg_engine) as session:
            alert = session.get(Alert, result.alert_ids[0])
            assert alert is not None
            assert alert.kind is AlertKind.ASSIGNMENT
            assert alert.rule_id is None
            assert alert.vip_id is None
            assert alert.user_id == assignee_id
            deliveries = list(
                session.execute(select(AlertDelivery).where(AlertDelivery.alert_id == alert.id)).scalars()
            )
            assert {(row.channel, row.recipient) for row in deliveries} == {
                (AlertChannel.EMAIL, assignee_email),
                (AlertChannel.SLACK, "U0ASSIGNEE"),
            }
            slack_delivery = next(row for row in deliveries if row.channel is AlertChannel.SLACK)
            session.expunge(slack_delivery)
            assert all(row.kind is not None and row.kind.value == "assignment" for row in deliveries)
            assert other_email not in {row.recipient for row in deliveries}
            assert "rule-team@example.test" not in {row.recipient for row in deliveries}
            rendered = deliveries[0].rendered
            assert rendered is not None
            assert rendered["vip_names"] == [vip_a_name]
            dumped = json.dumps(rendered)
            assert vip_b_name not in dumped
            assert "9876543210" not in dumped
            assert "98XXXXXX10" in dumped
            assert "[other VIP]" in dumped
            rule_alerts = int(
                session.execute(
                    select(func.count()).select_from(Alert).where(Alert.rule_id.in_(fixture.rule_ids))
                ).scalar_one()
            )
            assert rule_alerts == 0
            assert assignee_id is not None

        open_route = respx.post("https://slack.com/api/conversations.open").mock(
            return_value=Response(200, json={"ok": True, "channel": {"id": "D0ASSIGNEE"}})
        )
        post_route = respx.post("https://slack.com/api/chat.postMessage").mock(
            return_value=Response(200, json={"ok": True, "channel": "D0ASSIGNEE", "ts": "1700000000.000700"})
        )
        slack_channel = SlackChannel(
            Settings(
                _env_file=None,
                slack_bot_token="xoxb-test-token",
                slack_webhook_url="",
                slack_api_base_url="https://slack.com",
            )
        )
        assert slack_delivery.rendered is not None
        reference = await slack_channel.send(slack_delivery, slack_delivery.rendered)
        assert json.loads(open_route.calls.last.request.content.decode()) == {"users": "U0ASSIGNEE"}
        assert json.loads(post_route.calls.last.request.content.decode())["channel"] == "D0ASSIGNEE"
        assert reference == {
            "channel": "D0ASSIGNEE",
            "ts": "1700000000.000700",
            "thread_ts": "1700000000.000700",
        }
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_duplicate_assignment_event_creates_one_notice(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    event_id = f"test-assignment-dup-{uuid.uuid4().hex}"
    fixture.event_ids.append(event_id)
    try:
        with Session(pg_engine) as session:
            vip = VIP(name=f"Assign Dup Vip {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            fixture.vip_ids.append(vip.id)
            assignee = fixture.make_user(session)
            session.add(UserVipScope(user_id=assignee.id, vip_id=vip.id))
            incident = fixture.make_incident(session, vip_ids=[vip.id])
            payload = _assigned_payload(session, incident, assignee.id)
            session.commit()

        results = []
        for _ in range(2):
            with Session(pg_engine) as session:
                result = process_event(
                    session,
                    payload,
                    event_id=event_id,
                    dashboard_base_url="http://localhost:5173",
                )
                session.commit()
                results.append(result)
        assert results[0].duplicate is False
        assert results[0].deliveries_created == 1
        assert results[1].duplicate is True
        with Session(pg_engine) as session:
            count = int(
                session.execute(
                    select(func.count())
                    .select_from(Alert)
                    .where(Alert.kind == AlertKind.ASSIGNMENT)
                    .where(Alert.incident_ids.overlap(fixture.incident_ids))
                ).scalar_one()
            )
        assert count == 1
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_assignment_to_unknown_or_inactive_assignee_creates_no_notice(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            vip = VIP(name=f"Assign Unknown Vip {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            fixture.vip_ids.append(vip.id)
            inactive = fixture.make_user(session, is_active=False)
            incident = fixture.make_incident(session, vip_ids=[vip.id])
            unknown_payload = _assigned_payload(session, incident, uuid.uuid4())
            inactive_payload = _assigned_payload(session, incident, inactive.id)
            session.commit()

        for payload in (unknown_payload, inactive_payload):
            event_id = f"test-assignment-unknown-{uuid.uuid4().hex}"
            fixture.event_ids.append(event_id)
            with Session(pg_engine) as session:
                result = process_event(
                    session,
                    payload,
                    event_id=event_id,
                    dashboard_base_url="http://localhost:5173",
                )
                session.commit()
            assert result.alert_ids == []
            assert result.deliveries_created == 0
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_assignment_for_leak_incident_has_no_snippet(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    event_id = f"test-assignment-leak-{uuid.uuid4().hex}"
    fixture.event_ids.append(event_id)
    try:
        with Session(pg_engine) as session:
            vip = VIP(name=f"Assign Leak Vip {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            fixture.vip_ids.append(vip.id)
            assignee = fixture.make_user(session)
            session.add(UserVipScope(user_id=assignee.id, vip_id=vip.id))
            incident = fixture.make_incident(
                session,
                vip_ids=[vip.id],
                threat_types=["leak"],
                text="leaked text that must not appear",
            )
            payload = _assigned_payload(session, incident, assignee.id)
            session.commit()

        with Session(pg_engine) as session:
            result = process_event(
                session,
                payload,
                event_id=event_id,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
            assert len(result.alert_ids) == 1
            rendered = session.execute(
                select(AlertDelivery.rendered).where(AlertDelivery.alert_id == result.alert_ids[0])
            ).scalar_one()
        assert rendered is not None
        assert rendered["snippet"] is None
        assert "leaked text" not in json.dumps(rendered)
    finally:
        fixture.cleanup()
