"""Incident API integration tests (Postgres)."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis.api.main import app
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.db import get_session
from aegis.common.events import IncidentChange, parse_incident_event
from aegis.common.models.collected import AccountVipScore, Item, ItemVip
from aegis.common.models.enums import (
    DetectionScope,
    IncidentEventType,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
    MatchSource,
    ScoreState,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Detection, Incident, IncidentEvent, IncidentItem, IncidentNote, IncidentVip
from aegis.common.models.ops import Label, Outbox, SuppressionRule, User
from aegis.common.models.reference import VIP
from aegis.pipeline.normalizer import Normalizer
from aegis.pipeline.scoring import DetectorScore, VipLink, build_explanation

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def _payload(text: str, seed: int) -> dict[str, Any]:
    item = generate(
        SyntheticConfig(
            seed=seed,
            campaign_accounts=1,
            impersonators=0,
            leaks=0,
            hinglish_threats=0,
            criticism=0,
        )
    )[0]
    payload = json.loads(item.model_dump_json())
    payload["content"]["text"] = text
    return payload


def _create_item(session: Session, text: str, seed: int) -> uuid.UUID:
    normalized = Normalizer().normalize(session, _payload(text, seed))
    return uuid.UUID(normalized.item_id)


def _create_incident(
    session: Session,
    item_id: uuid.UUID,
    vip_id: uuid.UUID,
    *,
    severity: Severity = Severity.MEDIUM,
    risk: float = 0.6,
    merged_into_id: uuid.UUID | None = None,
) -> Incident:
    incident = Incident(
        subject_type=IncidentSubject.ITEM,
        item_id=item_id,
        source=Source.TELEGRAM,
        language="en",
        risk_score=risk,
        severity=severity,
        threat_types=["violent_threat"],
        explanation="test incident",
        scoring_config_version=1,
        merged_into_id=merged_into_id,
    )
    session.add(incident)
    session.flush()
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
    session.flush()
    return incident


def _create_account_incident(session: Session, account_id: uuid.UUID, vip_id: uuid.UUID) -> Incident:
    incident = Incident(
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account_id,
        subject_vip_id=vip_id,
        source=Source.TELEGRAM,
        language=None,
        risk_score=0.9,
        severity=Severity.HIGH,
        threat_types=["impersonation"],
        explanation="account incident",
        scoring_config_version=1,
    )
    session.add(incident)
    session.flush()
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
    session.flush()
    return incident


@pytest.fixture
def client(pg_engine) -> Iterator[TestClient]:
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
        app.dependency_overrides.clear()


@pytest.fixture
def context(pg_engine) -> dict[str, Any]:
    suffix = uuid.uuid4().hex[:8]
    with Session(pg_engine) as session:
        users = UserService(session)
        created: dict[str, User] = {}
        for role in (UserRole.ADMIN, UserRole.LEAD, UserRole.ANALYST, UserRole.VIEWER):
            created[role.value] = users.create_user(
                email=f"{role.value}-{suffix}@example.test",
                password="password",
                role=role,
            )
        vip_a = VIP(name=f"Vip A {suffix}")
        vip_b = VIP(name=f"Vip B {suffix}")
        session.add_all([vip_a, vip_b])
        session.flush()
        users.set_scope(created["analyst"].id, vip_a.id)
        users.set_scope(created["lead"].id, vip_a.id)
        session.commit()

        tokens = {role: create_access_token(created[role].id, role) for role in ("admin", "lead", "analyst", "viewer")}
        return {
            "tokens": tokens,
            "user_ids": {role: str(user.id) for role, user in created.items()},
            "vip_a": str(vip_a.id),
            "vip_b": str(vip_b.id),
            "vip_a_uuid": vip_a.id,
            "vip_b_uuid": vip_b.id,
            "vip_a_name": vip_a.name,
            "vip_b_name": vip_b.name,
            "suffix": suffix,
        }


def _auth(context: dict[str, Any], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {context['tokens'][role]}"}


@DB_REQUIRED
def test_list_filters_and_vip_scope(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_a = _create_item(session, "I will kill him tomorrow", seed=71)
        item_b = _create_item(session, "different item text", seed=72)
        incident_a = _create_incident(session, item_a, context["vip_a_uuid"], severity=Severity.CRITICAL, risk=0.95)
        _create_incident(session, item_b, context["vip_b_uuid"], severity=Severity.LOW, risk=0.35)
        session.commit()
        incident_a_id = str(incident_a.id)

    analyst = client.get("/incidents", headers=_auth(context, "analyst"))
    assert analyst.status_code == 200
    assert [row["id"] for row in analyst.json()["items"]] == [incident_a_id]

    lead = client.get(
        "/incidents",
        params={"vip_id": [context["vip_a"]]},
        headers=_auth(context, "lead"),
    )
    assert lead.status_code == 200
    assert len(lead.json()["items"]) == 1

    filtered = client.get("/incidents", params={"severity": ["critical"]}, headers=_auth(context, "lead"))
    assert [row["id"] for row in filtered.json()["items"]] == [incident_a_id]

    denied = client.get(f"/incidents/{incident_a_id}", headers=_auth(context, "analyst"))
    assert denied.status_code == 200


@DB_REQUIRED
def test_detail_hides_incidents_outside_scope(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_b = _create_item(session, "out of scope item", seed=73)
        incident_b = _create_incident(session, item_b, context["vip_b_uuid"])
        session.commit()
        incident_b_id = str(incident_b.id)

    response = client.get(f"/incidents/{incident_b_id}", headers=_auth(context, "analyst"))
    assert response.status_code == 404


@DB_REQUIRED
def test_lead_without_vip_scope_sees_no_incidents(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "lead scope regression item", seed=74)
        incident = _create_incident(session, item, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)
        unscoped_lead = UserService(session).create_user(
            email=f"lead-unscoped-{uuid.uuid4().hex[:8]}@example.test",
            password="password",
            role=UserRole.LEAD,
        )
        session.commit()
        unscoped_token = create_access_token(unscoped_lead.id, unscoped_lead.role.value)

    unscoped_headers = {"Authorization": f"Bearer {unscoped_token}"}
    listed = client.get("/incidents", headers=unscoped_headers)
    assert listed.status_code == 200
    assert listed.json()["items"] == []

    filtered = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=unscoped_headers)
    assert filtered.status_code == 200
    assert filtered.json()["items"] == []

    denied = client.get(f"/incidents/{incident_id}", headers=unscoped_headers)
    assert denied.status_code == 404

    scoped_listed = client.get("/incidents", headers=_auth(context, "lead"))
    assert scoped_listed.status_code == 200
    assert [row["id"] for row in scoped_listed.json()["items"]] == [incident_id]

    scoped_detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert scoped_detail.status_code == 200

    admin_listed = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "admin"))
    assert admin_listed.status_code == 200
    assert [row["id"] for row in admin_listed.json()["items"]] == [incident_id]


@DB_REQUIRED
def test_multi_vip_incident_hides_other_vips_from_a_scoped_lead(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "multi vip incident text", seed=120)
        incident = _create_incident(session, item, context["vip_a_uuid"], severity=Severity.HIGH)
        session.add(IncidentVip(incident_id=incident.id, vip_id=context["vip_b_uuid"]))
        incident.explanation = (
            f"High risk 0.81; signals: text_lexicon (0.90); "
            f"VIP: {context['vip_a_name']}, {context['vip_b_name']}; reach 42."
        )
        session.commit()
        incident_id = str(incident.id)

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200
    body = detail.json()["incident"]
    assert body["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in body["explanation"]
    assert context["vip_a_name"] in body["explanation"]
    assert "[other VIP]" in body["explanation"]

    listed = client.get("/incidents", headers=_auth(context, "lead"))
    assert listed.status_code == 200
    row = next(row for row in listed.json()["items"] if row["id"] == incident_id)
    assert row["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in row["explanation"]

    admin_detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "admin"))
    assert admin_detail.status_code == 200
    admin_body = admin_detail.json()["incident"]
    assert sorted(admin_body["vip_ids"]) == sorted([context["vip_a"], context["vip_b"]])
    assert context["vip_b_name"] in admin_body["explanation"]


@DB_REQUIRED
def test_mutation_responses_carry_the_callers_vip_scope(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "mutation scope item", seed=140)
        incident = _create_incident(session, item, context["vip_a_uuid"], severity=Severity.HIGH)
        session.add(IncidentVip(incident_id=incident.id, vip_id=context["vip_b_uuid"]))
        incident.explanation = (
            f"High risk 0.81; signals: text_lexicon (0.90); "
            f"VIP: {context['vip_a_name']}, {context['vip_b_name']}; reach 42."
        )
        session.commit()
        incident_id = str(incident.id)

    transition = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert transition.status_code == 200, transition.text
    transition_body = transition.json()
    assert transition_body["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in transition_body["explanation"]
    assert context["vip_a_name"] in transition_body["explanation"]
    assert transition_body["status"] == "under_review"

    assigned = client.post(
        f"/incidents/{incident_id}/assign",
        json={"assignee_id": context["user_ids"]["analyst"]},
        headers=_auth(context, "lead"),
    )
    assert assigned.status_code == 200, assigned.text
    assigned_body = assigned.json()
    assert assigned_body["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in assigned_body["explanation"]
    assert context["vip_a_name"] in assigned_body["explanation"]
    assert assigned_body["assignee_id"] == context["user_ids"]["analyst"]

    admin = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "escalated"},
        headers=_auth(context, "admin"),
    )
    assert admin.status_code == 200, admin.text
    admin_body = admin.json()
    assert sorted(admin_body["vip_ids"]) == sorted([context["vip_a"], context["vip_b"]])
    assert context["vip_a_name"] in admin_body["explanation"]
    assert context["vip_b_name"] in admin_body["explanation"]

    with Session(pg_engine) as session:
        event_types = list(
            session.execute(
                select(IncidentEvent.event_type)
                .where(IncidentEvent.incident_id == uuid.UUID(incident_id))
                .order_by(IncidentEvent.at)
            ).scalars()
        )
        payloads = list(
            session.execute(
                select(Outbox.payload)
                .where(Outbox.event_type == "incident.updated")
                .where(Outbox.payload["incident_id"].astext == incident_id)
            ).scalars()
        )
    assert event_types.count(IncidentEventType.STATUS_CHANGE) == 2
    assert event_types.count(IncidentEventType.ASSIGN) == 1
    changes = [parse_incident_event(payload).change for payload in payloads]
    assert changes.count(IncidentChange.STATUS) == 2
    assert changes.count(IncidentChange.ASSIGNED) == 1


@DB_REQUIRED
def test_vip_below_the_incident_threshold_stays_hidden_from_a_scoped_lead(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    """A VIP the item links but the incident does not must not leak.

    The scorer names every VIP an item links in the explanation, while an
    incident links only the VIPs at or above the incident threshold, so the
    explanation of an incident can name a second VIP that has no incident
    link. The rows are built directly to that state because the threshold
    itself is the scoring rule and is covered by the scoring tests.
    """

    with Session(pg_engine) as session:
        item = _create_item(session, "below threshold vip item", seed=160)
        incident = _create_incident(session, item, context["vip_a_uuid"], severity=Severity.HIGH)
        session.add(
            ItemVip(
                item_id=item,
                vip_id=context["vip_b_uuid"],
                match_confidence=0.4,
                match_source=MatchSource.ALIAS,
                matched_value=context["vip_b_name"],
            )
        )
        incident.explanation = build_explanation(
            [DetectorScore(detector="text_lexicon", score=0.9)],
            [
                VipLink(vip_id=context["vip_a_uuid"], name=context["vip_a_name"]),
                VipLink(vip_id=context["vip_b_uuid"], name=context["vip_b_name"]),
            ],
            risk=0.81,
            severity="high",
            followers=0,
            engagement_total=42,
        )
        session.commit()
        incident_id = str(incident.id)
        linked = {
            str(value)
            for value in session.execute(
                select(IncidentVip.vip_id).where(IncidentVip.incident_id == incident.id)
            ).scalars()
        }
        item_links = {
            str(value) for value in session.execute(select(ItemVip.vip_id).where(ItemVip.item_id == item)).scalars()
        }
    assert linked == {context["vip_a"]}
    assert context["vip_b"] in item_links

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200, detail.text
    body = detail.json()["incident"]
    assert body["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in body["explanation"]
    assert context["vip_a_name"] in body["explanation"]

    listed = client.get("/incidents", headers=_auth(context, "lead"))
    assert listed.status_code == 200, listed.text
    row = next(item for item in listed.json()["items"] if item["id"] == incident_id)
    assert row["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in row["explanation"]
    assert context["vip_a_name"] in row["explanation"]

    transition = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert transition.status_code == 200, transition.text
    assert transition.json()["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in transition.json()["explanation"]
    assert context["vip_a_name"] in transition.json()["explanation"]

    assigned = client.post(
        f"/incidents/{incident_id}/assign",
        json={"assignee_id": context["user_ids"]["analyst"]},
        headers=_auth(context, "lead"),
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["vip_ids"] == [context["vip_a"]]
    assert context["vip_b_name"] not in assigned.json()["explanation"]
    assert context["vip_a_name"] in assigned.json()["explanation"]

    admin = client.get(f"/incidents/{incident_id}", headers=_auth(context, "admin"))
    assert admin.status_code == 200, admin.text
    admin_body = admin.json()["incident"]
    assert admin_body["vip_ids"] == [context["vip_a"]]
    assert context["vip_a_name"] in admin_body["explanation"]
    assert context["vip_b_name"] in admin_body["explanation"]

    with Session(pg_engine) as session:
        single_item = _create_item(session, "single vip item", seed=161)
        single = _create_incident(session, single_item, context["vip_a_uuid"], severity=Severity.HIGH)
        single.explanation = build_explanation(
            [DetectorScore(detector="text_lexicon", score=0.9)],
            [VipLink(vip_id=context["vip_a_uuid"], name=context["vip_a_name"])],
            risk=0.81,
            severity="high",
            followers=0,
            engagement_total=42,
        )
        session.commit()
        single_id = str(single.id)
        single_explanation = single.explanation
    single_detail = client.get(f"/incidents/{single_id}", headers=_auth(context, "lead"))
    assert single_detail.status_code == 200, single_detail.text
    assert single_detail.json()["incident"]["vip_ids"] == [context["vip_a"]]
    assert single_detail.json()["incident"]["explanation"] == single_explanation


@DB_REQUIRED
def test_missing_and_out_of_scope_incidents_are_indistinguishable(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "indistinguishable item", seed=150)
        incident = _create_incident(session, item, context["vip_b_uuid"])
        session.commit()
        out_of_scope_id = str(incident.id)

    missing_id = str(uuid.uuid4())
    missing = client.get(f"/incidents/{missing_id}", headers=_auth(context, "lead"))
    out_of_scope = client.get(f"/incidents/{out_of_scope_id}", headers=_auth(context, "lead"))
    assert missing.status_code == out_of_scope.status_code == 404
    assert missing.json().keys() == out_of_scope.json().keys()
    assert missing.json()["detail"].replace(missing_id, "") == out_of_scope.json()["detail"].replace(
        out_of_scope_id, ""
    )

    transition = client.post(
        f"/incidents/{out_of_scope_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert transition.status_code == 404
    assert transition.json()["detail"] == missing.json()["detail"].replace(missing_id, out_of_scope_id)

    bulk = client.post(
        "/incidents/bulk/status",
        json={"incident_ids": [missing_id, out_of_scope_id], "status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert bulk.status_code == 200, bulk.text
    errors = bulk.json()["errors"]
    assert len(errors) == 2
    assert errors[0].replace(missing_id, "") == errors[1].replace(out_of_scope_id, "")

    with Session(pg_engine) as session:
        assert session.get(Incident, uuid.UUID(out_of_scope_id)).status == IncidentStatus.NEW


@DB_REQUIRED
def test_bulk_transition_reports_per_item_errors(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_in_scope = _create_item(session, "bulk in scope item", seed=130)
        incident_in_scope = _create_incident(session, item_in_scope, context["vip_a_uuid"])
        item_out_of_scope = _create_item(session, "bulk out of scope item", seed=131)
        incident_out_of_scope = _create_incident(session, item_out_of_scope, context["vip_b_uuid"])
        session.commit()
        in_scope_id = str(incident_in_scope.id)
        out_of_scope_id = str(incident_out_of_scope.id)

    response = client.post(
        "/incidents/bulk/status",
        json={"incident_ids": [in_scope_id, out_of_scope_id, str(uuid.uuid4())], "status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["applied"] == 1
    assert len(body["errors"]) == 2
    assert any(out_of_scope_id in error for error in body["errors"])
    assert any("not found" in error for error in body["errors"])

    with Session(pg_engine) as session:
        assert session.get(Incident, uuid.UUID(in_scope_id)).status == IncidentStatus.UNDER_REVIEW
        assert session.get(Incident, uuid.UUID(out_of_scope_id)).status == IncidentStatus.NEW


@DB_REQUIRED
def test_keyset_pagination(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        for index in range(3):
            item = _create_item(session, f"pagination item {index} alpha", seed=80 + index)
            _create_incident(session, item, context["vip_a_uuid"], risk=0.4 + index / 100)
        session.commit()

    first = client.get("/incidents", params={"limit": 2}, headers=_auth(context, "lead")).json()
    assert len(first["items"]) == 2
    assert first["next_cursor"]

    second = client.get(
        "/incidents",
        params={"limit": 2, "cursor": first["next_cursor"], "vip_id": [context["vip_a"]]},
        headers=_auth(context, "lead"),
    ).json()
    assert len(second["items"]) == 1
    ids = [row["id"] for row in first["items"]] + [row["id"] for row in second["items"]]
    assert len(set(ids)) == 3


@DB_REQUIRED
def test_status_workflow_rules(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "workflow item text", seed=90)
        incident = _create_incident(session, item, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)

    viewer = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "viewer"),
    )
    assert viewer.status_code == 403

    review = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "analyst"),
    )
    assert review.status_code == 200, review.text
    assert review.json()["status"] == "under_review"

    missing_outcome = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "resolved"},
        headers=_auth(context, "analyst"),
    )
    assert missing_outcome.status_code == 422, missing_outcome.text

    resolved = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "resolved", "outcome": "no_action_needed"},
        headers=_auth(context, "analyst"),
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["outcome"] == "no_action_needed"

    analyst_reopen = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review", "reason": "new evidence"},
        headers=_auth(context, "analyst"),
    )
    assert analyst_reopen.status_code == 409

    lead_reopen_no_reason = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert lead_reopen_no_reason.status_code == 409

    lead_reopen = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review", "reason": "new evidence"},
        headers=_auth(context, "lead"),
    )
    assert lead_reopen.status_code == 200

    with Session(pg_engine) as session:
        events = session.execute(
            select(func.count())
            .select_from(IncidentEvent)
            .where(IncidentEvent.event_type == IncidentEventType.STATUS_CHANGE)
        ).scalar_one()
    assert events >= 3


@DB_REQUIRED
def test_false_positive_creates_label(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "false positive candidate", seed=91)
        incident = _create_incident(session, item, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)

    client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "analyst"),
    )
    response = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "false_positive"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 200, response.text

    with Session(pg_engine) as session:
        label_count = session.execute(
            select(func.count()).select_from(Label).where(Label.incident_id == uuid.UUID(incident_id))
        ).scalar_one()
    assert label_count == 1


@DB_REQUIRED
def test_merged_incident_is_read_only(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_a = _create_item(session, "account incident placeholder", seed=92)
        source_item = session.get(Item, item_a)
        assert source_item is not None
        assert source_item.account_id is not None
        account_incident = _create_account_incident(session, source_item.account_id, context["vip_a_uuid"])
        item_b = _create_item(session, "merged item placeholder", seed=93)
        merged = _create_incident(
            session,
            item_b,
            context["vip_a_uuid"],
            merged_into_id=account_incident.id,
        )
        session.commit()
        merged_id = str(merged.id)

    response = client.post(
        f"/incidents/{merged_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert response.status_code == 409

    note = client.post(
        f"/incidents/{merged_id}/notes",
        json={"body": "still allowed"},
        headers=_auth(context, "analyst"),
    )
    assert note.status_code == 201


@DB_REQUIRED
def test_assign_note_and_bulk(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        incident_ids = []
        for index in range(2):
            item = _create_item(session, f"bulk item {index} text", seed=100 + index)
            incident = _create_incident(session, item, context["vip_a_uuid"])
            incident_ids.append(str(incident.id))
        session.commit()

    assigned = client.post(
        f"/incidents/{incident_ids[0]}/assign",
        json={"assignee_id": context["user_ids"]["analyst"]},
        headers=_auth(context, "lead"),
    )
    assert assigned.status_code == 200
    assert assigned.json()["assignee_id"] == context["user_ids"]["analyst"]

    note = client.post(
        f"/incidents/{incident_ids[0]}/notes",
        json={"body": "reviewed"},
        headers=_auth(context, "analyst"),
    )
    assert note.status_code == 201

    bulk = client.post(
        "/incidents/bulk/status",
        json={"incident_ids": incident_ids, "status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert bulk.status_code == 200
    assert bulk.json()["applied"] == 2

    detail = client.get(f"/incidents/{incident_ids[0]}", headers=_auth(context, "analyst")).json()
    assert len(detail["history"]) >= 3
    assert len(detail["notes"]) == 1

    with Session(pg_engine) as session:
        note_rows = session.execute(
            select(func.count()).select_from(IncidentNote).where(IncidentNote.incident_id == uuid.UUID(incident_ids[0]))
        ).scalar_one()
        payloads = list(
            session.execute(
                select(Outbox.payload)
                .where(Outbox.event_type == "incident.updated")
                .where(Outbox.payload["incident_id"].astext == incident_ids[0])
            ).scalars()
        )
    assert note_rows == 1

    events = [parse_incident_event(payload) for payload in payloads]
    assert all(event.schema_version == 2 for event in events)
    assert [event.change for event in events].count(IncidentChange.ASSIGNED) == 1
    assert [event.change for event in events].count(IncidentChange.NOTE) == 1
    assert [event.change for event in events].count(IncidentChange.STATUS) == 1
    assigned_event = next(event for event in events if event.change is IncidentChange.ASSIGNED)
    assert assigned_event.assignee_id == uuid.UUID(context["user_ids"]["analyst"])
    assert assigned_event.actor_id == uuid.UUID(context["user_ids"]["lead"])
    note_event = next(event for event in events if event.change is IncidentChange.NOTE)
    assert note_event.actor_id == uuid.UUID(context["user_ids"]["analyst"])
    status_event = next(event for event in events if event.change is IncidentChange.STATUS)
    assert status_event.actor_id == uuid.UUID(context["user_ids"]["lead"])
    assert status_event.status.value == "under_review"


@DB_REQUIRED
def test_payload_includes_vip_item_and_assignee(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "enriched incident snippet", seed=110)
        incident = _create_incident(session, item, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)
        item_id = str(item)

    assigned = client.post(
        f"/incidents/{incident_id}/assign",
        json={"assignee_id": context["user_ids"]["analyst"]},
        headers=_auth(context, "lead"),
    )
    assert assigned.status_code == 200, assigned.text

    listing = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "lead")).json()
    row = next(row for row in listing["items"] if row["id"] == incident_id)
    assert row["vip_ids"] == [context["vip_a"]]
    assert row["item"]["id"] == item_id
    assert row["item"]["text"] == "enriched incident snippet"
    assert row["item"]["source"] == "replay"
    assert row["assignee"]["id"] == context["user_ids"]["analyst"]
    assert row["account"]["id"]

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "analyst")).json()
    assert detail["incident"]["vip_ids"] == [context["vip_a"]]
    assert detail["incident"]["item"]["id"] == item_id
    assert detail["incident"]["assignee"]["id"] == context["user_ids"]["analyst"]

    with Session(pg_engine) as session:
        payload = (
            session.execute(
                select(Outbox.payload)
                .where(Outbox.event_type == "incident.updated")
                .where(Outbox.payload["incident_id"].astext == incident_id)
                .order_by(Outbox.created_at.desc())
            )
            .scalars()
            .first()
        )
    assert payload is not None
    assert payload["vip_ids"] == [context["vip_a"]]


@DB_REQUIRED
def test_source_removed_serializes_on_list_detail_and_mutation_views(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "source removed flag item", seed=170)
        incident = _create_incident(session, item, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)

    listed = client.get("/incidents", headers=_auth(context, "lead"))
    assert listed.status_code == 200, listed.text
    row = next(item for item in listed.json()["items"] if item["id"] == incident_id)
    assert row["source_removed"] is False

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200, detail.text
    assert detail.json()["incident"]["source_removed"] is False

    with Session(pg_engine) as session:
        flagged = session.get(Incident, uuid.UUID(incident_id))
        assert flagged is not None
        flagged.source_removed = True
        session.commit()

    listed_after = client.get("/incidents", headers=_auth(context, "lead"))
    assert listed_after.status_code == 200, listed_after.text
    row_after = next(item for item in listed_after.json()["items"] if item["id"] == incident_id)
    assert row_after["source_removed"] is True

    detail_after = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert detail_after.status_code == 200, detail_after.text
    assert detail_after.json()["incident"]["source_removed"] is True

    transition = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "lead"),
    )
    assert transition.status_code == 200, transition.text
    assert transition.json()["source_removed"] is True


@DB_REQUIRED
def test_account_incident_list_detail_summary_scope_and_language_none(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        from aegis.common.models.collected import Account

        item_a = _create_item(session, "account incident in scope item", seed=180)
        source_item = session.get(Item, item_a)
        assert source_item is not None
        assert source_item.account_id is not None
        account = session.get(Account, source_item.account_id)
        assert account is not None
        account.bio = "suspect bio"
        account.followers = 1234
        account.verified = False
        account.avatar_object_key = "avatars/suspect.png"
        account.created_at_platform = datetime(2026, 11, 1, tzinfo=UTC)
        account.self_labels = ["parody"]
        account.profile_hash = "hash-api-account"
        account_incident = _create_account_incident(session, account.id, context["vip_a_uuid"])
        item_b = _create_item(session, "account incident out of scope item", seed=181)
        source_b = session.get(Item, item_b)
        assert source_b is not None
        assert source_b.account_id is not None
        out_of_scope = _create_account_incident(session, source_b.account_id, context["vip_b_uuid"])
        session.commit()
        account_incident_id = str(account_incident.id)
        out_of_scope_id = str(out_of_scope.id)

    listed = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "lead"))
    assert listed.status_code == 200, listed.text
    assert account_incident_id in [row["id"] for row in listed.json()["items"]]
    assert out_of_scope_id not in [row["id"] for row in listed.json()["items"]]

    denied = client.get(f"/incidents/{out_of_scope_id}", headers=_auth(context, "analyst"))
    assert denied.status_code == 404

    detail = client.get(f"/incidents/{account_incident_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["incident"]["subject_type"] == "account"
    assert body["incident"]["language"] is None
    assert body["incident"]["predecessor_id"] is None
    assert body["account"]["bio"] == "suspect bio"
    assert body["account"]["followers"] == 1234
    assert body["account"]["verified"] is False
    assert body["account"]["avatar_object_key"] == "avatars/suspect.png"
    assert body["account"]["self_labels"] == ["parody"]
    assert body["account"]["created_at_platform"] is not None

    none_listed = client.get(
        "/incidents",
        params={"vip_id": [context["vip_a"]], "language": ["none"]},
        headers=_auth(context, "lead"),
    )
    assert none_listed.status_code == 200, none_listed.text
    assert account_incident_id in [row["id"] for row in none_listed.json()["items"]]


@DB_REQUIRED
def test_merged_hidden_by_default_and_attached_items_present(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item_a = _create_item(session, "merged visibility attached item", seed=182)
        source_item = session.get(Item, item_a)
        assert source_item is not None
        assert source_item.account_id is not None
        account_incident = _create_account_incident(session, source_item.account_id, context["vip_a_uuid"])
        session.add(IncidentItem(incident_id=account_incident.id, item_id=item_a, item_risk=0.42))
        item_b = _create_item(session, "merged visibility merged item", seed=183)
        merged = _create_incident(session, item_b, context["vip_a_uuid"], merged_into_id=account_incident.id)
        session.add(IncidentItem(incident_id=account_incident.id, item_id=item_b, item_risk=0.6))
        session.commit()
        account_id = str(account_incident.id)
        merged_id = str(merged.id)
        item_a_id = str(item_a)

    default = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "lead"))
    assert default.status_code == 200, default.text
    assert merged_id not in [row["id"] for row in default.json()["items"]]

    included = client.get(
        "/incidents",
        params={"vip_id": [context["vip_a"]], "include_merged": ["true"]},
        headers=_auth(context, "lead"),
    )
    assert included.status_code == 200, included.text
    assert merged_id in [row["id"] for row in included.json()["items"]]

    detail = client.get(f"/incidents/{account_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200, detail.text
    body = detail.json()
    attached = body["attached_items"]
    assert {row["item"]["id"] for row in attached} == {item_a_id, str(item_b)}
    by_item = {row["item"]["id"]: row for row in attached}
    assert by_item[item_a_id]["item_risk"] == pytest.approx(0.42)
    assert by_item[str(item_b)]["merged_into_id"] == account_id
    assert by_item[str(item_b)]["item_incident_id"] == merged_id
    assert body["incident"]["attached_items"] == attached


@DB_REQUIRED
def test_assign_on_merged_rejected(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_a = _create_item(session, "assign merged placeholder", seed=184)
        source_item = session.get(Item, item_a)
        assert source_item is not None
        assert source_item.account_id is not None
        account_incident = _create_account_incident(session, source_item.account_id, context["vip_a_uuid"])
        item_b = _create_item(session, "assign merged item", seed=185)
        merged = _create_incident(session, item_b, context["vip_a_uuid"], merged_into_id=account_incident.id)
        session.commit()
        merged_id = str(merged.id)

    response = client.post(
        f"/incidents/{merged_id}/assign",
        json={"assignee_id": context["user_ids"]["analyst"]},
        headers=_auth(context, "lead"),
    )
    assert response.status_code == 409


@DB_REQUIRED
def test_account_false_positive_creates_suppression_rule(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "account fp suppression item", seed=186)
        source_item = session.get(Item, item)
        assert source_item is not None
        assert source_item.account_id is not None
        account_id = source_item.account_id
        from aegis.common.models.collected import Account

        account = session.get(Account, account_id)
        assert account is not None
        account.profile_hash = "hash-fp-api"
        incident = _create_account_incident(session, account_id, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)

    review = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "analyst"),
    )
    assert review.status_code == 200, review.text
    response = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "false_positive"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 200, response.text

    with Session(pg_engine) as session:
        rules = list(
            session.execute(
                select(SuppressionRule).where(
                    SuppressionRule.match["account_id"].astext == str(account_id),
                    SuppressionRule.match["vip_id"].astext == context["vip_a"],
                )
            ).scalars()
        )
    matching = [rule for rule in rules if rule.match.get("profile_hash") == "hash-fp-api"]
    assert len(matching) >= 1
    rule = matching[-1]
    assert rule.scope.value == "account"
    assert rule.expires_at is not None
    assert rule.expires_at > datetime.now(UTC) + timedelta(days=89)


@DB_REQUIRED
def test_account_incident_detail_shows_only_subject_vip_detections(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "two vip impersonation item", seed=190)
        source_item = session.get(Item, item)
        assert source_item is not None
        assert source_item.account_id is not None
        account_id = source_item.account_id
        incident_a = _create_account_incident(session, account_id, context["vip_a_uuid"])
        incident_b = _create_account_incident(session, account_id, context["vip_b_uuid"])
        for vip_uuid_key, name_key, threshold in (
            ("vip_a_uuid", "vip_a_name", 0.70),
            ("vip_b_uuid", "vip_b_name", 0.55),
        ):
            session.add(
                Detection(
                    scope=DetectionScope.ACCOUNT,
                    account_id=account_id,
                    vip_id=context[vip_uuid_key],
                    detector="impersonation",
                    model_version="impersonation-v1",
                    input_variant=InputVariant.TEXT,
                    score=0.90,
                    label="impersonation",
                    spans=[{"text": context[name_key]}],
                    details={"threshold": threshold, "vip_name": context[name_key]},
                )
            )
        session.commit()
        incident_a_id = str(incident_a.id)
        incident_b_id = str(incident_b.id)

    lead_detail = client.get(f"/incidents/{incident_a_id}", headers=_auth(context, "lead"))
    assert lead_detail.status_code == 200, lead_detail.text
    lead_detections = lead_detail.json()["detections"]
    assert len(lead_detections) == 1
    assert lead_detections[0]["detector"] == "impersonation"
    assert lead_detections[0]["details"]["threshold"] == pytest.approx(0.70)
    lead_blob = json.dumps(lead_detections)
    assert context["vip_a_name"] in lead_blob
    assert context["vip_b_name"] not in lead_blob

    admin_detail = client.get(f"/incidents/{incident_a_id}", headers=_auth(context, "admin"))
    assert admin_detail.status_code == 200, admin_detail.text
    admin_detections = admin_detail.json()["detections"]
    assert len(admin_detections) == 1
    assert admin_detections[0]["details"]["threshold"] == pytest.approx(0.70)
    admin_blob = json.dumps(admin_detections)
    assert context["vip_a_name"] in admin_blob
    assert context["vip_b_name"] not in admin_blob

    admin_b_detail = client.get(f"/incidents/{incident_b_id}", headers=_auth(context, "admin"))
    assert admin_b_detail.status_code == 200, admin_b_detail.text
    admin_b_detections = admin_b_detail.json()["detections"]
    assert len(admin_b_detections) == 1
    assert admin_b_detections[0]["details"]["threshold"] == pytest.approx(0.55)
    admin_b_blob = json.dumps(admin_b_detections)
    assert context["vip_b_name"] in admin_b_blob
    assert context["vip_a_name"] not in admin_b_blob


@DB_REQUIRED
def test_author_impersonation_pending_only_on_pending_item_detail(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "author pending detail item", seed=191)
        source_item = session.get(Item, item)
        assert source_item is not None
        assert source_item.account_id is not None
        account_id = source_item.account_id
        incident = _create_incident(session, item, context["vip_a_uuid"])
        account_incident = _create_account_incident(session, account_id, context["vip_a_uuid"])
        bare_item = _create_item(session, "author no score row item", seed=192)
        bare_incident = _create_incident(session, bare_item, context["vip_a_uuid"])
        session.commit()
        incident_id = str(incident.id)
        account_incident_id = str(account_incident.id)
        bare_incident_id = str(bare_incident.id)

    listed = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "lead"))
    assert listed.status_code == 200, listed.text
    listed_row = next(row for row in listed.json()["items"] if row["id"] == incident_id)
    assert listed_row["author_impersonation_pending"] is False

    bare = client.get(f"/incidents/{bare_incident_id}", headers=_auth(context, "lead"))
    assert bare.status_code == 200, bare.text
    assert bare.json()["incident"]["author_impersonation_pending"] is False

    with Session(pg_engine) as session:
        session.add(
            AccountVipScore(
                account_id=account_id,
                vip_id=context["vip_a_uuid"],
                state=ScoreState.PENDING_EMBEDDINGS,
                prescreen_score=0.5,
            )
        )
        session.commit()

    pending = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert pending.status_code == 200, pending.text
    assert pending.json()["incident"]["author_impersonation_pending"] is True

    account_detail = client.get(f"/incidents/{account_incident_id}", headers=_auth(context, "lead"))
    assert account_detail.status_code == 200, account_detail.text
    assert account_detail.json()["incident"]["author_impersonation_pending"] is False

    with Session(pg_engine) as session:
        row = session.get(AccountVipScore, (account_id, context["vip_a_uuid"]))
        assert row is not None
        row.state = ScoreState.SCORED
        session.commit()

    scored = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert scored.status_code == 200, scored.text
    assert scored.json()["incident"]["author_impersonation_pending"] is False


@DB_REQUIRED
def test_author_impersonation_pending_visible_vips_and_list(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item = _create_item(session, "author pending scoped item", seed=193)
        source_item = session.get(Item, item)
        assert source_item is not None
        assert source_item.account_id is not None
        account_id = source_item.account_id
        incident = _create_incident(session, item, context["vip_a_uuid"])
        session.add(IncidentVip(incident_id=incident.id, vip_id=context["vip_b_uuid"]))
        session.add(
            AccountVipScore(
                account_id=account_id,
                vip_id=context["vip_b_uuid"],
                state=ScoreState.PENDING_EMBEDDINGS,
                prescreen_score=0.5,
            )
        )
        session.commit()
        incident_id = str(incident.id)

    lead_detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert lead_detail.status_code == 200, lead_detail.text
    assert lead_detail.json()["incident"]["author_impersonation_pending"] is False

    admin_detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "admin"))
    assert admin_detail.status_code == 200, admin_detail.text
    assert admin_detail.json()["incident"]["author_impersonation_pending"] is True

    listed = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "lead"))
    assert listed.status_code == 200, listed.text
    listed_row = next(row for row in listed.json()["items"] if row["id"] == incident_id)
    assert listed_row["author_impersonation_pending"] is False

    with Session(pg_engine) as session:
        session.add(
            AccountVipScore(
                account_id=account_id,
                vip_id=context["vip_a_uuid"],
                state=ScoreState.PENDING_EMBEDDINGS,
                prescreen_score=0.5,
            )
        )
        session.commit()

    pending = client.get(f"/incidents/{incident_id}", headers=_auth(context, "lead"))
    assert pending.status_code == 200, pending.text
    assert pending.json()["incident"]["author_impersonation_pending"] is True

    listed_after = client.get("/incidents", params={"vip_id": [context["vip_a"]]}, headers=_auth(context, "lead"))
    assert listed_after.status_code == 200, listed_after.text
    listed_after_row = next(row for row in listed_after.json()["items"] if row["id"] == incident_id)
    assert listed_after_row["author_impersonation_pending"] is False
