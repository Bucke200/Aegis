"""Alert acknowledgement tests (Postgres) and Slack signature tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from aegis.alerting.ack import verify_slack_signature
from aegis.api.main import app
from aegis.api.routers.alerts import get_slack_channel
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.common.config import get_settings
from aegis.common.db import get_session
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    Severity,
    UserRole,
)
from aegis.common.models.ops import Alert, AlertDelivery, AuditLog, User, UserVipScope
from aegis.common.models.reference import VIP

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

SLACK_SECRET = "test-slack-signing-secret"


class FakeSlackChannel:
    def __init__(self) -> None:
        self.updates: list[dict[str, Any]] = []

    async def update_acknowledged(
        self,
        *,
        channel: str,
        ts: str,
        rendered: Any,
        acknowledged_by: str,
    ) -> dict[str, Any]:
        self.updates.append(
            {
                "channel": channel,
                "ts": ts,
                "rendered": dict(rendered),
                "acknowledged_by": acknowledged_by,
            }
        )
        return {"ok": True}


class Fixture:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.vip_ids: list[uuid.UUID] = []
        self.user_ids: list[uuid.UUID] = []
        self.alert_ids: list[uuid.UUID] = []
        self.audit_ids: list[uuid.UUID] = []

    def cleanup(self) -> None:
        with Session(self.engine) as session:
            session.rollback()
            if self.audit_ids:
                session.execute(delete(AuditLog).where(AuditLog.id.in_(self.audit_ids)))
            if self.alert_ids:
                session.execute(delete(Alert).where(Alert.id.in_(self.alert_ids)))
            if self.user_ids:
                session.execute(delete(UserVipScope).where(UserVipScope.user_id.in_(self.user_ids)))
                session.execute(delete(User).where(User.id.in_(self.user_ids)))
            if self.vip_ids:
                session.execute(delete(Alert).where(Alert.vip_id.in_(self.vip_ids)))
                session.execute(delete(UserVipScope).where(UserVipScope.vip_id.in_(self.vip_ids)))
                session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
            session.commit()


@pytest.fixture
def fake_slack() -> Iterator[FakeSlackChannel]:
    fake = FakeSlackChannel()
    app.dependency_overrides[get_slack_channel] = lambda: fake
    try:
        yield fake
    finally:
        app.dependency_overrides.pop(get_slack_channel, None)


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
                email=f"ack-{role.value}-{suffix}@example.test",
                password="password",
                role=role,
                display_name=f"{role.value.title()} User",
            )
        created["analyst"].slack_user_id = "U_ANALYST"
        created["analyst"].display_name = "Slack Analyst"
        created["lead"].slack_user_id = "U0LEAD0001"
        created["viewer"].slack_user_id = "U0VIEWER01"
        unscoped = users.create_user(
            email=f"ack-analyst-unscoped-{suffix}@example.test",
            password="password",
            role=UserRole.ANALYST,
            display_name="Unscoped Analyst",
        )
        unscoped.slack_user_id = "U0UNSCOPED"
        created["analyst_unscoped"] = unscoped
        inactive = users.create_user(
            email=f"ack-inactive-{suffix}@example.test",
            password="password",
            role=UserRole.ANALYST,
            display_name="Inactive Analyst",
        )
        inactive.slack_user_id = "U0INACTIVE"
        inactive.is_active = False
        created["analyst_inactive"] = inactive
        fixture.user_ids.extend(user.id for user in created.values())
        vip_a = VIP(name=f"Ack Vip A {suffix}")
        vip_b = VIP(name=f"Ack Vip B {suffix}")
        session.add_all([vip_a, vip_b])
        session.flush()
        fixture.vip_ids.extend([vip_a.id, vip_b.id])
        users.set_scope(created["analyst"].id, vip_a.id)
        users.set_scope(created["lead"].id, vip_a.id)
        users.set_scope(created["analyst_inactive"].id, vip_a.id)
        alerts: dict[str, Alert] = {}
        for key, vip in (("a", vip_a), ("b", vip_b)):
            alert = Alert(
                incident_ids=[uuid.uuid4()],
                group_key=f"test-ack-{key}-{uuid.uuid4().hex}",
                vip_id=vip.id,
                severity=Severity.CRITICAL,
                threat_type="violent_threat",
                kind=AlertKind.IMMEDIATE,
            )
            session.add(alert)
            session.flush()
            fixture.alert_ids.append(alert.id)
            alerts[key] = alert
            session.add(
                AlertDelivery(
                    alert_id=alert.id,
                    channel=AlertChannel.SLACK,
                    recipient="C123456",
                    kind=AlertDeliveryKind.INITIAL,
                    status=AlertDeliveryStatus.SENT,
                    external_ref={"channel": "C123456", "ts": "1700000000.000100"},
                    rendered={"title": "[critical] threat", "alert_id": str(alert.id), "severity": "critical"},
                )
            )
        session.flush()
        session.commit()
        tokens = {role: create_access_token(created[role].id, role) for role in ("admin", "lead", "analyst", "viewer")}
        tokens["analyst_unscoped"] = create_access_token(created["analyst_unscoped"].id, "analyst")
        yield {
            "fixture": fixture,
            "tokens": tokens,
            "user_ids": {role: user.id for role, user in created.items()},
            "alert_a": alerts["a"].id,
            "alert_b": alerts["b"].id,
        }
    fixture.cleanup()


def _auth(context: dict[str, Any], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {context['tokens'][role]}"}


def _load_alert(engine: Engine, alert_id: uuid.UUID) -> Alert:
    with Session(engine) as session:
        row = session.get(Alert, alert_id)
        assert row is not None
        session.expunge(row)
        return row


def _denial_audit_rows(engine: Engine, alert_id: uuid.UUID) -> list[AuditLog]:
    with Session(engine) as session:
        rows = list(
            session.execute(
                select(AuditLog)
                .where(AuditLog.action == "alert.acknowledgement_denied")
                .where(AuditLog.target == str(alert_id))
                .order_by(AuditLog.at)
            ).scalars()
        )
        for row in rows:
            session.expunge(row)
        return rows


def _ack_audit_rows(engine: Engine, alert_id: uuid.UUID) -> list[AuditLog]:
    with Session(engine) as session:
        rows = list(
            session.execute(
                select(AuditLog)
                .where(AuditLog.action == "alert.acknowledged")
                .where(AuditLog.target == str(alert_id))
                .order_by(AuditLog.at)
            ).scalars()
        )
        for row in rows:
            session.expunge(row)
        return rows


@DB_REQUIRED
def test_api_acknowledge_scoped_and_idempotent(
    client: TestClient, context: dict[str, Any], pg_engine: Engine, fake_slack: FakeSlackChannel
) -> None:
    alert_id = context["alert_a"]
    response = client.post(f"/alerts/{alert_id}/acknowledge", headers=_auth(context, "analyst"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["acknowledged_by"] == str(context["user_ids"]["analyst"])
    assert body["acknowledged_at"] is not None
    first_ack_at = body["acknowledged_at"]

    again = client.post(f"/alerts/{alert_id}/acknowledge", headers=_auth(context, "lead"))
    assert again.status_code == 200
    assert again.json()["acknowledged_at"] == first_ack_at
    assert again.json()["acknowledged_by"] == str(context["user_ids"]["analyst"])

    row = _load_alert(pg_engine, alert_id)
    assert row.acknowledged_by == context["user_ids"]["analyst"]
    audits = _ack_audit_rows(pg_engine, alert_id)
    assert len(audits) == 1
    assert audits[0].actor_id == context["user_ids"]["analyst"]
    assert audits[0].details["source"] == "api"
    context["fixture"].audit_ids.extend(audit.id for audit in audits)


@DB_REQUIRED
def test_api_acknowledge_denials_and_admin_global(
    client: TestClient, context: dict[str, Any], pg_engine: Engine, fake_slack: FakeSlackChannel
) -> None:
    viewer = client.post(f"/alerts/{context['alert_a']}/acknowledge", headers=_auth(context, "viewer"))
    assert viewer.status_code == 403

    analyst_out = client.post(f"/alerts/{context['alert_b']}/acknowledge", headers=_auth(context, "analyst"))
    assert analyst_out.status_code == 404
    assert _load_alert(pg_engine, context["alert_b"]).acknowledged_at is None

    lead_out = client.post(f"/alerts/{context['alert_b']}/acknowledge", headers=_auth(context, "lead"))
    assert lead_out.status_code == 404

    admin = client.post(f"/alerts/{context['alert_b']}/acknowledge", headers=_auth(context, "admin"))
    assert admin.status_code == 200
    assert admin.json()["acknowledged_by"] == str(context["user_ids"]["admin"])
    audits = _ack_audit_rows(pg_engine, context["alert_b"])
    context["fixture"].audit_ids.extend(audit.id for audit in audits)


def _sign(secret: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(secret.encode(), b"v0:" + timestamp.encode() + b":" + body, hashlib.sha256).hexdigest()
    return f"v0:{digest}"


def _slack_body(
    alert_id: uuid.UUID, slack_user_id: str, *, channel: str = "C123456", ts: str = "1700000000.000100"
) -> bytes:
    payload = {
        "type": "block_actions",
        "user": {"id": slack_user_id},
        "container": {"channel_id": channel, "message_ts": ts},
        "message": {"channel": channel, "ts": ts},
        "actions": [{"action_id": "ack", "value": str(alert_id)}],
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


def _slack_post(client: TestClient, alert_id: uuid.UUID, slack_user_id: str) -> Any:
    body = _slack_body(alert_id, slack_user_id)
    timestamp = str(int(time.time()))
    return client.post(
        "/alerts/slack/interactions",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": timestamp,
            "X-Slack-Signature": _sign(SLACK_SECRET, timestamp, body),
        },
    )


@pytest.fixture
def slack_secret_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("AEGIS_SLACK_SIGNING_SECRET", SLACK_SECRET)
    get_settings.cache_clear()
    try:
        yield
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()


@DB_REQUIRED
def test_slack_interaction_acknowledges_mapped_user(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    body = _slack_body(alert_id, "U_ANALYST")
    timestamp = str(int(time.time()))
    response = client.post(
        "/alerts/slack/interactions",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": timestamp,
            "X-Slack-Signature": _sign(SLACK_SECRET, timestamp, body),
        },
    )
    assert response.status_code == 200, response.text
    row = _load_alert(pg_engine, alert_id)
    assert row.acknowledged_at is not None
    assert row.acknowledged_by == context["user_ids"]["analyst"]
    assert fake_slack.updates
    assert fake_slack.updates[0]["channel"] == "C123456"
    assert fake_slack.updates[0]["ts"] == "1700000000.000100"
    assert fake_slack.updates[0]["acknowledged_by"] == "Slack Analyst"
    audits = _ack_audit_rows(pg_engine, alert_id)
    assert len(audits) == 1
    assert audits[0].details["slack_user_id"] == "U_ANALYST"
    context["fixture"].audit_ids.extend(audit.id for audit in audits)


@DB_REQUIRED
def test_slack_interaction_unmapped_user_acknowledges_with_null_actor(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    body = _slack_body(alert_id, "U_UNKNOWN")
    timestamp = str(int(time.time()))
    response = client.post(
        "/alerts/slack/interactions",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": timestamp,
            "X-Slack-Signature": _sign(SLACK_SECRET, timestamp, body),
        },
    )
    assert response.status_code == 200, response.text
    row = _load_alert(pg_engine, alert_id)
    assert row.acknowledged_at is not None
    assert row.acknowledged_by is None
    assert fake_slack.updates[0]["acknowledged_by"] == "Slack user U_UNKNOWN"
    audits = _ack_audit_rows(pg_engine, alert_id)
    assert audits[0].actor_id is None
    assert audits[0].details["slack_user_id"] == "U_UNKNOWN"
    context["fixture"].audit_ids.extend(audit.id for audit in audits)


@DB_REQUIRED
def test_slack_mapped_viewer_cannot_acknowledge(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    response = _slack_post(client, alert_id, "U0VIEWER01")
    assert response.status_code == 200, response.text
    assert response.json() == {"ok": True}
    assert _load_alert(pg_engine, alert_id).acknowledged_at is None
    assert fake_slack.updates == []
    denials = _denial_audit_rows(pg_engine, alert_id)
    assert len(denials) == 1
    assert denials[0].actor_id == context["user_ids"]["viewer"]
    assert denials[0].details["reason"] == "role"
    assert denials[0].details["slack_user_id"] == "U0VIEWER01"
    context["fixture"].audit_ids.extend(audit.id for audit in denials)


@DB_REQUIRED
def test_slack_mapped_unscoped_analyst_cannot_acknowledge(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    response = _slack_post(client, alert_id, "U0UNSCOPED")
    assert response.status_code == 200, response.text
    assert response.json() == {"ok": True}
    assert _load_alert(pg_engine, alert_id).acknowledged_at is None
    assert fake_slack.updates == []
    denials = _denial_audit_rows(pg_engine, alert_id)
    assert len(denials) == 1
    assert denials[0].actor_id == context["user_ids"]["analyst_unscoped"]
    assert denials[0].details["reason"] == "scope"
    context["fixture"].audit_ids.extend(audit.id for audit in denials)


@DB_REQUIRED
def test_slack_mapped_scoped_lead_can_acknowledge(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    response = _slack_post(client, alert_id, "U0LEAD0001")
    assert response.status_code == 200, response.text
    row = _load_alert(pg_engine, alert_id)
    assert row.acknowledged_at is not None
    assert row.acknowledged_by == context["user_ids"]["lead"]
    assert fake_slack.updates
    audits = _ack_audit_rows(pg_engine, alert_id)
    assert len(audits) == 1
    context["fixture"].audit_ids.extend(audit.id for audit in audits)


@DB_REQUIRED
def test_slack_mapped_inactive_user_cannot_acknowledge(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    response = _slack_post(client, alert_id, "U0INACTIVE")
    assert response.status_code == 200, response.text
    assert response.json() == {"ok": True}
    assert _load_alert(pg_engine, alert_id).acknowledged_at is None
    assert fake_slack.updates == []
    denials = _denial_audit_rows(pg_engine, alert_id)
    assert len(denials) == 1
    assert denials[0].details["reason"] == "inactive_user"
    assert denials[0].details["slack_user_id"] == "U0INACTIVE"
    assert denials[0].actor_id == context["user_ids"]["analyst_inactive"]
    assert _ack_audit_rows(pg_engine, alert_id) == []
    context["fixture"].audit_ids.extend(audit.id for audit in denials)


@DB_REQUIRED
def test_slack_ack_update_uses_the_sent_render(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    with Session(pg_engine) as session:
        session.add(
            AlertDelivery(
                alert_id=alert_id,
                channel=AlertChannel.SLACK,
                recipient="C123456",
                kind=AlertDeliveryKind.UPDATE,
                status=AlertDeliveryStatus.PENDING,
                rendered={"title": "pending update", "alert_id": str(alert_id)},
            )
        )
        session.commit()

    response = _slack_post(client, alert_id, "U_ANALYST")
    assert response.status_code == 200, response.text
    assert fake_slack.updates
    assert fake_slack.updates[0]["rendered"]["title"] == "[critical] threat"


@DB_REQUIRED
def test_slack_interaction_bad_and_stale_signature_rejected(
    client: TestClient,
    context: dict[str, Any],
    pg_engine: Engine,
    fake_slack: FakeSlackChannel,
    slack_secret_env: None,
) -> None:
    alert_id = context["alert_a"]
    body = _slack_body(alert_id, "U_ANALYST")
    timestamp = str(int(time.time()))
    bad = client.post(
        "/alerts/slack/interactions",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": timestamp,
            "X-Slack-Signature": "v0:deadbeef",
        },
    )
    assert bad.status_code == 401
    assert _load_alert(pg_engine, alert_id).acknowledged_at is None

    stale_timestamp = str(int(time.time()) - 360)
    stale = client.post(
        "/alerts/slack/interactions",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": stale_timestamp,
            "X-Slack-Signature": _sign(SLACK_SECRET, stale_timestamp, body),
        },
    )
    assert stale.status_code == 401
    assert _load_alert(pg_engine, alert_id).acknowledged_at is None
    assert fake_slack.updates == []


def test_verify_slack_signature_accept_reject_stale() -> None:
    body = b"payload=test"
    now = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
    timestamp = str(int(now.timestamp()))
    signature = _sign("secret", timestamp, body)
    assert verify_slack_signature(
        signing_secret="secret", timestamp=timestamp, signature=signature, raw_body=body, now=now
    )
    assert not verify_slack_signature(
        signing_secret="secret", timestamp=timestamp, signature="v0:bad", raw_body=body, now=now
    )
    assert not verify_slack_signature(
        signing_secret="secret", timestamp=timestamp, signature=signature, raw_body=b"tampered", now=now
    )
    stale = str(int(now.timestamp()) - 301)
    stale_signature = _sign("secret", stale, body)
    assert not verify_slack_signature(
        signing_secret="secret", timestamp=stale, signature=stale_signature, raw_body=body, now=now
    )
    assert not verify_slack_signature(
        signing_secret="", timestamp=timestamp, signature=signature, raw_body=body, now=now
    )
    assert not verify_slack_signature(
        signing_secret="secret", timestamp=None, signature=signature, raw_body=body, now=now
    )
