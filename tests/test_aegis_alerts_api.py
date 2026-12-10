"""Alerts and alert-rules API tests (Postgres)."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from aegis.api.main import app
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.common.db import get_session
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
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
from aegis.common.models.ops import Alert, AlertDelivery, AlertRule, AuditLog, User, UserVipScope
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
        self.alert_ids: list[uuid.UUID] = []
        self.incident_ids: list[uuid.UUID] = []
        self.item_ids: list[uuid.UUID] = []
        self.account_ids: list[uuid.UUID] = []

    def cleanup(self) -> None:
        with Session(self.engine) as session:
            session.rollback()
            targets = [str(value) for value in self.alert_ids + self.rule_ids]
            if targets:
                session.execute(delete(AuditLog).where(AuditLog.target.in_(targets)))
            if self.user_ids:
                session.execute(delete(AuditLog).where(AuditLog.actor_id.in_(self.user_ids)))
            if self.rule_ids:
                session.execute(delete(Alert).where(Alert.rule_id.in_(self.rule_ids)))
                session.execute(delete(AlertRule).where(AlertRule.id.in_(self.rule_ids)))
            if self.alert_ids:
                session.execute(delete(Alert).where(Alert.id.in_(self.alert_ids)))
            if self.incident_ids:
                session.execute(delete(IncidentVip).where(IncidentVip.incident_id.in_(self.incident_ids)))
                session.execute(delete(Incident).where(Incident.id.in_(self.incident_ids)))
            if self.item_ids:
                session.execute(delete(Item).where(Item.id.in_(self.item_ids)))
            if self.account_ids:
                session.execute(delete(Account).where(Account.id.in_(self.account_ids)))
            if self.user_ids:
                session.execute(delete(AlertRule).where(AlertRule.scope_id.in_(self.user_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.user_id.in_(self.user_ids)))
                session.execute(delete(User).where(User.id.in_(self.user_ids)))
            if self.vip_ids:
                session.execute(delete(Alert).where(Alert.vip_id.in_(self.vip_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.vip_id.in_(self.vip_ids)))
                session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
            session.commit()


@pytest.fixture
def client(pg_engine: Engine) -> Iterator[TestClient]:
    def override_session() -> Iterator[Session]:
        session = Session(bind=pg_engine, expire_on_commit=False)
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.dependency_overrides[get_session] = override_session
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_session, None)


@pytest.fixture
def context(pg_engine: Engine) -> Iterator[dict[str, Any]]:
    fixture = Fixture(pg_engine)
    suffix = uuid.uuid4().hex[:8]
    with Session(pg_engine) as session:
        users = UserService(session)
        created: dict[str, User] = {}
        for role in (UserRole.ADMIN, UserRole.LEAD, UserRole.ANALYST, UserRole.VIEWER):
            created[role.value] = users.create_user(
                email=f"alerts-{role.value}-{suffix}@example.test",
                password="password",
                role=role,
            )
        fixture.user_ids.extend(user.id for user in created.values())
        vip_a = VIP(name=f"Alerts Vip A {suffix}")
        vip_b = VIP(name=f"Alerts Vip B {suffix}")
        session.add_all([vip_a, vip_b])
        session.flush()
        fixture.vip_ids.extend([vip_a.id, vip_b.id])
        users.set_scope(created["analyst"].id, vip_a.id)
        users.set_scope(created["lead"].id, vip_a.id)
        users.set_scope(created["viewer"].id, vip_a.id)

        alerts: dict[str, Alert] = {}
        for key, vip, severity, acked in (
            ("a", vip_a, Severity.CRITICAL, False),
            ("b", vip_b, Severity.HIGH, False),
            ("acked", vip_a, Severity.HIGH, True),
        ):
            alert = Alert(
                incident_ids=[uuid.uuid4()],
                group_key=f"test-alerts-{key}-{uuid.uuid4().hex}",
                vip_id=vip.id,
                severity=severity,
                threat_type="violent_threat",
                kind=AlertKind.IMMEDIATE,
                created_at=datetime(2026, 12, 11, 10, 0, tzinfo=UTC),
                acknowledged_at=datetime(2026, 12, 11, 10, 5, tzinfo=UTC) if acked else None,
                acknowledged_by=created["admin"].id if acked else None,
            )
            session.add(alert)
            session.flush()
            fixture.alert_ids.append(alert.id)
            alerts[key] = alert
            session.add(
                AlertDelivery(
                    alert_id=alert.id,
                    channel=AlertChannel.EMAIL,
                    recipient="team@example.test",
                    kind=AlertDeliveryKind.INITIAL,
                )
            )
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
            text="orphan alert item",
            collected_at=datetime(2026, 12, 11, 8, 0, tzinfo=UTC),
        )
        session.add(item)
        session.flush()
        fixture.item_ids.append(item.id)
        orphan_incident = Incident(
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            source=Source.TELEGRAM,
            severity=Severity.LOW,
            threat_types=["violent_threat"],
            explanation="orphan alert incident",
            created_at=datetime(2026, 12, 11, 8, 5, tzinfo=UTC),
        )
        session.add(orphan_incident)
        session.flush()
        fixture.incident_ids.append(orphan_incident.id)
        orphan_incident_id = orphan_incident.id
        session.add(IncidentVip(incident_id=orphan_incident_id, vip_id=vip_a.id))
        orphan_alert = Alert(
            incident_ids=[orphan_incident_id],
            group_key=f"test-alerts-orphan-{uuid.uuid4().hex}",
            vip_id=None,
            severity=Severity.LOW,
            threat_type="violent_threat",
            kind=AlertKind.IMMEDIATE,
            created_at=datetime(2026, 12, 11, 9, 0, tzinfo=UTC),
        )
        session.add(orphan_alert)
        session.flush()
        fixture.alert_ids.append(orphan_alert.id)
        alerts["orphan"] = orphan_alert

        def direct_rule(scope: AlertScope, scope_id: uuid.UUID) -> AlertRule:
            rule = AlertRule(
                scope=scope,
                scope_id=scope_id,
                min_severity=Severity.HIGH,
                channels=["email"],
                recipients=[{"channel": "email", "address": "direct@example.test"}],
                name=f"direct-{scope.value}",
            )
            session.add(rule)
            session.flush()
            fixture.rule_ids.append(rule.id)
            return rule

        direct_rules = {
            "vip_a": direct_rule(AlertScope.VIP, vip_a.id),
            "vip_b": direct_rule(AlertScope.VIP, vip_b.id),
            "lead_user": direct_rule(AlertScope.USER, created["lead"].id),
            "analyst_user": direct_rule(AlertScope.USER, created["analyst"].id),
        }
        session.commit()
        tokens = {role: create_access_token(created[role].id, role) for role in ("admin", "lead", "analyst", "viewer")}
        yield {
            "fixture": fixture,
            "tokens": tokens,
            "user_ids": {role: user.id for role, user in created.items()},
            "vip_a": vip_a.id,
            "vip_b": vip_b.id,
            "alert_a": alerts["a"].id,
            "alert_b": alerts["b"].id,
            "alert_acked": alerts["acked"].id,
            "alert_orphan": alerts["orphan"].id,
            "rules": {key: rule.id for key, rule in direct_rules.items()},
        }
    fixture.cleanup()


def _auth(context: dict[str, Any], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {context['tokens'][role]}"}


def _alert_ids(response: Any) -> list[str]:
    assert response.status_code == 200, response.text
    return [row["id"] for row in response.json()]


def _rule_payload(vip_id: uuid.UUID, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "Critical VIP rule",
        "scope": "vip",
        "scope_id": str(vip_id),
        "min_severity": "high",
        "channels": ["email", "slack"],
        "quiet_hours": {"start": "22:00", "end": "06:00"},
        "escalation_after": 15,
        "secondary_recipient": "email:secondary@example.test",
        "enabled": True,
        "recipients": [{"channel": "email", "address": "team@example.test"}],
        "digest_severities": ["medium"],
        "digest_interval": "hourly",
        "timezone": "Asia/Kolkata",
    }
    payload.update(overrides)
    return payload


def _audit_actions(engine: Engine, target: str) -> list[str]:
    with Session(engine) as session:
        return list(
            session.execute(
                select(AuditLog.action).where(AuditLog.target == target).order_by(AuditLog.at, AuditLog.id)
            ).scalars()
        )


@DB_REQUIRED
def test_list_alerts_scope_and_filters(client: TestClient, context: dict[str, Any]) -> None:
    analyst = client.get("/alerts", headers=_auth(context, "analyst"))
    assert set(_alert_ids(analyst)) == {
        str(context["alert_a"]),
        str(context["alert_acked"]),
        str(context["alert_orphan"]),
    }
    by_id = {row["id"]: row for row in analyst.json()}
    assert by_id[str(context["alert_a"])]["deliveries"][0]["channel"] == "email"
    assert by_id[str(context["alert_a"])]["deliveries"][0]["status"] == "pending"

    admin_ids = _alert_ids(client.get("/alerts", headers=_auth(context, "admin")))
    assert str(context["alert_b"]) in admin_ids
    assert len(admin_ids) == 4

    viewer_ids = _alert_ids(client.get("/alerts", headers=_auth(context, "viewer")))
    assert str(context["alert_b"]) not in viewer_ids

    unacked = client.get("/alerts?status=unacknowledged", headers=_auth(context, "analyst"))
    assert set(_alert_ids(unacked)) == {str(context["alert_a"]), str(context["alert_orphan"])}
    acked = client.get("/alerts?status=acknowledged", headers=_auth(context, "analyst"))
    assert _alert_ids(acked) == [str(context["alert_acked"])]

    critical = client.get("/alerts?severity=critical", headers=_auth(context, "analyst"))
    assert _alert_ids(critical) == [str(context["alert_a"])]
    vip_b = client.get(f"/alerts?vip_id={context['vip_b']}", headers=_auth(context, "analyst"))
    assert _alert_ids(vip_b) == []
    own_vip = client.get(f"/alerts?vip_id={context['vip_a']}", headers=_auth(context, "analyst"))
    assert set(_alert_ids(own_vip)) == {str(context["alert_a"]), str(context["alert_acked"])}

    unauthenticated = client.get("/alerts")
    assert unauthenticated.status_code == 401


@DB_REQUIRED
def test_rules_visibility(client: TestClient, context: dict[str, Any]) -> None:
    analyst_ids = {row["id"] for row in client.get("/alerts/rules", headers=_auth(context, "analyst")).json()}
    assert str(context["rules"]["vip_a"]) in analyst_ids
    assert str(context["rules"]["analyst_user"]) in analyst_ids
    assert str(context["rules"]["vip_b"]) not in analyst_ids
    assert str(context["rules"]["lead_user"]) not in analyst_ids

    admin_ids = {row["id"] for row in client.get("/alerts/rules", headers=_auth(context, "admin")).json()}
    assert set(context["rules"].values()) <= {uuid.UUID(value) for value in admin_ids}


@DB_REQUIRED
def test_rule_create_happy_and_denials(client: TestClient, context: dict[str, Any], pg_engine: Engine) -> None:
    created_ids: list[str] = []

    lead_created = client.post("/alerts/rules", json=_rule_payload(context["vip_a"]), headers=_auth(context, "lead"))
    assert lead_created.status_code == 201, lead_created.text
    created_ids.append(lead_created.json()["id"])
    assert lead_created.json()["quiet_hours"] == {"start": "22:00", "end": "06:00"}
    assert lead_created.json()["recipients"] == [{"channel": "email", "address": "team@example.test"}]
    assert "alert_rule.created" in _audit_actions(pg_engine, lead_created.json()["id"])

    admin_created = client.post("/alerts/rules", json=_rule_payload(context["vip_b"]), headers=_auth(context, "admin"))
    assert admin_created.status_code == 201
    created_ids.append(admin_created.json()["id"])

    own = _rule_payload(context["vip_a"], scope="user", scope_id=str(context["user_ids"]["analyst"]))
    own_created = client.post("/alerts/rules", json=own, headers=_auth(context, "analyst"))
    assert own_created.status_code == 201
    created_ids.append(own_created.json()["id"])

    analyst_vip = client.post("/alerts/rules", json=_rule_payload(context["vip_a"]), headers=_auth(context, "analyst"))
    assert analyst_vip.status_code == 403

    lead_out = client.post("/alerts/rules", json=_rule_payload(context["vip_b"]), headers=_auth(context, "lead"))
    assert lead_out.status_code == 403

    foreign_user = _rule_payload(context["vip_a"], scope="user", scope_id=str(context["user_ids"]["lead"]))
    foreign = client.post("/alerts/rules", json=foreign_user, headers=_auth(context, "analyst"))
    assert foreign.status_code == 403

    context["fixture"].rule_ids.extend(uuid.UUID(value) for value in created_ids)


@DB_REQUIRED
def test_rule_validation(client: TestClient, context: dict[str, Any]) -> None:
    bad_timezone = client.post(
        "/alerts/rules", json=_rule_payload(context["vip_a"], timezone="Not/AZone"), headers=_auth(context, "admin")
    )
    assert bad_timezone.status_code == 422
    bad_secondary = client.post(
        "/alerts/rules",
        json=_rule_payload(context["vip_a"], secondary_recipient="sms:123"),
        headers=_auth(context, "admin"),
    )
    assert bad_secondary.status_code == 422
    bad_quiet = client.post(
        "/alerts/rules",
        json=_rule_payload(context["vip_a"], quiet_hours={"start": "25:00", "end": "06:00"}),
        headers=_auth(context, "admin"),
    )
    assert bad_quiet.status_code == 422
    sms_recipient = client.post(
        "/alerts/rules",
        json=_rule_payload(context["vip_a"], recipients=[{"channel": "sms", "address": "123"}]),
        headers=_auth(context, "admin"),
    )
    assert sms_recipient.status_code == 422
    negative_escalation = client.post(
        "/alerts/rules",
        json=_rule_payload(context["vip_a"], escalation_after=-1),
        headers=_auth(context, "admin"),
    )
    assert negative_escalation.status_code == 422


@DB_REQUIRED
def test_rule_patch_and_delete_scope(client: TestClient, context: dict[str, Any], pg_engine: Engine) -> None:
    vip_a_rule = str(context["rules"]["vip_a"])
    patched = client.patch(
        f"/alerts/rules/{vip_a_rule}", json={"name": "Renamed", "enabled": False}, headers=_auth(context, "lead")
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["name"] == "Renamed"
    assert patched.json()["enabled"] is False
    assert "alert_rule.updated" in _audit_actions(pg_engine, vip_a_rule)

    analyst_patch_vip = client.patch(
        f"/alerts/rules/{vip_a_rule}", json={"name": "Nope"}, headers=_auth(context, "analyst")
    )
    assert analyst_patch_vip.status_code == 403

    lead_patch_out = client.patch(
        f"/alerts/rules/{context['rules']['vip_b']}", json={"name": "Nope"}, headers=_auth(context, "lead")
    )
    assert lead_patch_out.status_code == 404

    analyst_patch_foreign = client.patch(
        f"/alerts/rules/{context['rules']['lead_user']}", json={"name": "Nope"}, headers=_auth(context, "analyst")
    )
    assert analyst_patch_foreign.status_code == 404

    own_rule = str(context["rules"]["analyst_user"])
    own_patch = client.patch(f"/alerts/rules/{own_rule}", json={"timezone": "UTC"}, headers=_auth(context, "analyst"))
    assert own_patch.status_code == 200
    assert own_patch.json()["timezone"] == "UTC"

    missing = client.patch(f"/alerts/rules/{uuid.uuid4()}", json={"name": "Nope"}, headers=_auth(context, "admin"))
    assert missing.status_code == 404

    deleted = client.delete(f"/alerts/rules/{own_rule}", headers=_auth(context, "analyst"))
    assert deleted.status_code == 204
    assert "alert_rule.deleted" in _audit_actions(pg_engine, own_rule)
    with Session(pg_engine) as session:
        assert session.get(AlertRule, uuid.UUID(own_rule)) is None

    foreign_delete = client.delete(f"/alerts/rules/{context['rules']['lead_user']}", headers=_auth(context, "analyst"))
    assert foreign_delete.status_code == 404


@DB_REQUIRED
def test_slack_user_id_admin_patch_and_me(client: TestClient, context: dict[str, Any], pg_engine: Engine) -> None:
    analyst_id = str(context["user_ids"]["analyst"])
    patched = client.patch(
        f"/users/{analyst_id}", json={"slack_user_id": "U_ADMIN_SET"}, headers=_auth(context, "admin")
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["slack_user_id"] == "U_ADMIN_SET"

    me = client.get("/auth/me", headers=_auth(context, "analyst"))
    assert me.status_code == 200
    assert me.json()["user"]["slack_user_id"] == "U_ADMIN_SET"

    updated = client.patch("/auth/me", json={"slack_user_id": "U_ME"}, headers=_auth(context, "analyst"))
    assert updated.status_code == 200
    assert updated.json()["user"]["slack_user_id"] == "U_ME"

    cleared = client.patch("/auth/me", json={"slack_user_id": ""}, headers=_auth(context, "analyst"))
    assert cleared.status_code == 200
    assert cleared.json()["user"]["slack_user_id"] is None

    set_again = client.patch("/auth/me", json={"slack_user_id": "U_ME2"}, headers=_auth(context, "analyst"))
    assert set_again.status_code == 200
    nulled = client.patch("/auth/me", json={"slack_user_id": None}, headers=_auth(context, "analyst"))
    assert nulled.status_code == 200
    assert nulled.json()["user"]["slack_user_id"] is None

    lead_me = client.get("/auth/me", headers=_auth(context, "lead"))
    assert lead_me.json()["user"]["slack_user_id"] is None

    with Session(pg_engine) as session:
        actions = list(
            session.execute(
                select(AuditLog)
                .where(AuditLog.actor_id == context["user_ids"]["analyst"])
                .where(AuditLog.action == "user.updated")
                .where(AuditLog.target == analyst_id)
            ).scalars()
        )
    assert actions

    assert client.patch("/auth/me", json={"slack_user_id": "U_X"}).status_code == 401
    forbidden = client.patch(
        f"/users/{analyst_id}", json={"slack_user_id": "U_HACK"}, headers=_auth(context, "analyst")
    )
    assert forbidden.status_code == 403
