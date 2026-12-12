"""Reveal API integration tests (Postgres)."""

from __future__ import annotations

import base64
import copy
import json
import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.api.main import app
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.config import get_settings
from aegis.common.db import get_session
from aegis.common.encryption import EncryptionKeyService, entry_aad, reset_encryption_cache
from aegis.common.models.collected import Item
from aegis.common.models.enums import (
    DetectionScope,
    IncidentSubject,
    InputVariant,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Detection, Incident, IncidentItem, IncidentVip
from aegis.common.models.ops import AuditLog, User
from aegis.common.models.reference import VIP
from aegis.detectors.leak import extract_leak_findings, leak_draft_from_findings
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

KEYS_JSON = json.dumps({"active": "k1", "keys": {"k1": base64.b64encode(bytes([9]) * 32).decode()}})
SERVICE = EncryptionKeyService.from_setting(KEYS_JSON)
PHONE = "+919876543210"
PHONE_MASKED = "+9" + "X" * 9 + "10"
PHONE_B = "+919876543211"
PHONE_B_MASKED = "+9" + "X" * 9 + "11"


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


def _create_item(session: Session, text: str, seed: int, created: dict[str, list[Any]]) -> uuid.UUID:
    normalized = Normalizer().normalize(session, _payload(text, seed))
    item_id = uuid.UUID(normalized.item_id)
    created["items"].append(item_id)
    return item_id


def _create_incident(
    session: Session,
    item_id: uuid.UUID,
    vip_id: uuid.UUID,
    created: dict[str, list[Any]],
    *,
    threat_types: list[str] | None = None,
) -> Incident:
    incident = Incident(
        subject_type=IncidentSubject.ITEM,
        item_id=item_id,
        source=Source.TELEGRAM,
        language="en",
        risk_score=0.9,
        severity=Severity.HIGH,
        threat_types=threat_types or ["leak"],
        explanation="reveal test incident",
        scoring_config_version=1,
    )
    session.add(incident)
    session.flush()
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
    session.flush()
    created["incidents"].append(incident.id)
    return incident


def _create_account_incident(
    session: Session,
    account_id: uuid.UUID,
    vip_id: uuid.UUID,
    created: dict[str, list[Any]],
) -> Incident:
    incident = Incident(
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account_id,
        subject_vip_id=vip_id,
        source=Source.TELEGRAM,
        language=None,
        risk_score=0.9,
        severity=Severity.HIGH,
        threat_types=["impersonation"],
        explanation="account reveal incident",
        scoring_config_version=1,
    )
    session.add(incident)
    session.flush()
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
    session.flush()
    created["incidents"].append(incident.id)
    return incident


def _leak_details() -> dict[str, Any]:
    return {
        "findings": [
            {
                "type": "mobile",
                "masked": PHONE_MASKED,
                "enc": SERVICE.encrypt(PHONE),
                "count": 1,
                "hashes": {"t1": "0" * 64},
            }
        ]
    }


def _fingerprint_details() -> dict[str, Any]:
    return {
        "matched": [
            {
                "vip_id": "00000000-0000-0000-0000-00000000000a",
                "kind": "phone",
                "salt_id": "t1",
                "masked": PHONE_MASKED,
                "enc": SERVICE.encrypt(PHONE),
            }
        ]
    }


def _create_detection(
    session: Session,
    created: dict[str, list[Any]],
    *,
    item_id: uuid.UUID | None = None,
    account_id: uuid.UUID | None = None,
    vip_id: uuid.UUID | None = None,
    detector: str = "leak_pattern",
    model_version: str = "leak-patterns-v1",
    details: dict[str, Any] | None = None,
) -> Detection:
    detection = Detection(
        scope=DetectionScope.ACCOUNT if account_id is not None else DetectionScope.ITEM,
        item_id=item_id,
        account_id=account_id,
        vip_id=vip_id,
        detector=detector,
        model_version=model_version,
        input_variant=InputVariant.TEXT,
        score=0.85,
        label="mobile",
        spans=[{"start": 0, "end": 10, "category": "mobile"}],
        details=details if details is not None else _leak_details(),
    )
    session.add(detection)
    session.flush()
    created["detections"].append(detection.id)
    return detection


@pytest.fixture
def client(pg_engine) -> Iterator[TestClient]:
    previous = os.environ.get("AEGIS_APP_ENCRYPTION_KEYS")
    os.environ["AEGIS_APP_ENCRYPTION_KEYS"] = KEYS_JSON
    get_settings.cache_clear()
    reset_encryption_cache()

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
        if previous is None:
            os.environ.pop("AEGIS_APP_ENCRYPTION_KEYS", None)
        else:
            os.environ["AEGIS_APP_ENCRYPTION_KEYS"] = previous
        get_settings.cache_clear()
        reset_encryption_cache()


@pytest.fixture
def context(pg_engine) -> Iterator[dict[str, Any]]:
    suffix = uuid.uuid4().hex[:8]
    created: dict[str, list[Any]] = {"items": [], "incidents": [], "detections": [], "users": [], "vips": []}
    with Session(pg_engine) as session:
        users_service = UserService(session)
        people = {
            "admin": users_service.create_user(
                email=f"admin-{suffix}@example.test", password="password", role=UserRole.ADMIN
            ),
            "analyst_grant": users_service.create_user(
                email=f"analyst-grant-{suffix}@example.test", password="password", role=UserRole.ANALYST
            ),
            "analyst": users_service.create_user(
                email=f"analyst-{suffix}@example.test", password="password", role=UserRole.ANALYST
            ),
            "analyst_grant_b": users_service.create_user(
                email=f"analyst-grant-b-{suffix}@example.test", password="password", role=UserRole.ANALYST
            ),
            "viewer": users_service.create_user(
                email=f"viewer-{suffix}@example.test", password="password", role=UserRole.VIEWER
            ),
            "outsider": users_service.create_user(
                email=f"outsider-{suffix}@example.test", password="password", role=UserRole.ANALYST
            ),
        }
        vip_a = VIP(name=f"Reveal Vip A {suffix}")
        vip_b = VIP(name=f"Reveal Vip B {suffix}")
        session.add_all([vip_a, vip_b])
        session.flush()
        users_service.set_scope(people["analyst_grant"].id, vip_a.id, can_reveal_sensitive=True)
        users_service.set_scope(people["analyst_grant_b"].id, vip_b.id, can_reveal_sensitive=True)
        users_service.set_scope(people["analyst"].id, vip_a.id)
        users_service.set_scope(people["viewer"].id, vip_a.id)
        users_service.set_scope(people["outsider"].id, vip_b.id)
        session.commit()
        created["users"] = [user.id for user in people.values()]
        created["vips"] = [vip_a.id, vip_b.id]
        ctx: dict[str, Any] = {
            "tokens": {role: create_access_token(user.id, role) for role, user in people.items()},
            "user_ids": {role: user.id for role, user in people.items()},
            "vip_a": vip_a.id,
            "vip_b": vip_b.id,
            "created": created,
            "suffix": suffix,
        }
        try:
            yield ctx
        finally:
            try:
                session.execute(delete(AuditLog).where(AuditLog.actor_id.in_(created["users"])))
                session.execute(delete(Incident).where(Incident.id.in_(created["incidents"])))
                session.execute(delete(Detection).where(Detection.id.in_(created["detections"])))
                session.execute(delete(Item).where(Item.id.in_(created["items"])))
                session.execute(delete(User).where(User.id.in_(created["users"])))
                session.execute(delete(VIP).where(VIP.id.in_(created["vips"])))
                session.commit()
            except Exception:
                session.rollback()
                raise


def _auth(context: dict[str, Any], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {context['tokens'][role]}"}


def _setup_two_vip_fingerprint(context: dict[str, Any], pg_engine, seed: int) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    with Session(pg_engine) as session:
        item_id = _create_item(session, f"call {PHONE} now", seed, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        session.add(IncidentVip(incident_id=incident.id, vip_id=context["vip_b"]))
        session.flush()
        details = {
            "matched": [
                {
                    "vip_id": str(context["vip_a"]),
                    "kind": "phone",
                    "salt_id": "t1",
                    "masked": PHONE_MASKED,
                    "enc": SERVICE.encrypt(PHONE),
                },
                {
                    "vip_id": str(context["vip_b"]),
                    "kind": "phone",
                    "salt_id": "t1",
                    "masked": PHONE_B_MASKED,
                    "enc": SERVICE.encrypt(PHONE_B),
                },
            ]
        }
        detection = _create_detection(
            session,
            context["created"],
            item_id=item_id,
            vip_id=context["vip_a"],
            detector="leak_fingerprint_match",
            model_version="leak-fingerprint-v1",
            details=details,
        )
        session.commit()
        return incident.id, detection.id, item_id


def _denial_audits(pg_engine, actor_id: uuid.UUID) -> list[AuditLog]:
    with Session(pg_engine) as session:
        return list(
            session.execute(
                select(AuditLog)
                .where(AuditLog.action == "detection.reveal_denied", AuditLog.actor_id == actor_id)
                .order_by(AuditLog.at, AuditLog.id)
            )
            .scalars()
            .all()
        )


def _setup_leak(context: dict[str, Any], pg_engine, seed: int) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    with Session(pg_engine) as session:
        item_id = _create_item(session, f"reveal test item call {PHONE} now", seed, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        detection = _create_detection(session, context["created"], item_id=item_id)
        session.commit()
        return incident.id, detection.id, item_id


def _reveal(
    client: TestClient, context: dict[str, Any], role: str, incident_id: Any, detection_id: Any, index: int = 0
):
    return client.post(
        f"/incidents/{incident_id}/detections/{detection_id}/reveal",
        json={"finding_index": index},
        headers=_auth(context, role),
    )


def _reveal_audits(pg_engine, actor_id: uuid.UUID) -> list[AuditLog]:
    with Session(pg_engine) as session:
        return list(
            session.execute(
                select(AuditLog)
                .where(AuditLog.action == "detection.revealed", AuditLog.actor_id == actor_id)
                .order_by(AuditLog.at, AuditLog.id)
            )
            .scalars()
            .all()
        )


@DB_REQUIRED
def test_admin_reveals_leak_finding_with_no_store_and_audit(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_leak(context, pg_engine, seed=9101)

    response = _reveal(client, context, "admin", incident_id, detection_id)

    assert response.status_code == 200
    assert response.headers.get("cache-control") == "no-store"
    assert response.json() == {"value": PHONE, "masked": PHONE_MASKED, "category": "mobile"}
    audits = _reveal_audits(pg_engine, context["user_ids"]["admin"])
    assert len(audits) == 1
    serialized = json.dumps(audits[0].details) + audits[0].action + str(audits[0].target)
    assert PHONE not in serialized
    assert "9876543210" not in serialized
    assert audits[0].details["masked"] == PHONE_MASKED
    assert audits[0].details["finding_index"] == 0
    assert audits[0].details["category"] == "mobile"
    assert audits[0].details["entry_vip_id"] is None


@DB_REQUIRED
def test_analyst_with_grant_reveals_fingerprint_finding(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_id = _create_item(session, "fingerprint reveal item", 9102, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        details = _fingerprint_details()
        details["matched"][0]["vip_id"] = str(context["vip_a"])
        detection = _create_detection(
            session,
            context["created"],
            item_id=item_id,
            vip_id=context["vip_a"],
            detector="leak_fingerprint_match",
            model_version="leak-fingerprint-v1",
            details=details,
        )
        session.commit()
        incident_id, detection_id = incident.id, detection.id

    response = _reveal(client, context, "analyst_grant", incident_id, detection_id)

    assert response.status_code == 200
    assert response.json() == {"value": PHONE, "masked": PHONE_MASKED, "category": "phone"}
    audits = _reveal_audits(pg_engine, context["user_ids"]["analyst_grant"])
    assert len(audits) == 1
    assert PHONE not in json.dumps(audits[0].details)
    assert audits[0].details["entry_vip_id"] == str(context["vip_a"])


@DB_REQUIRED
def test_two_vip_grant_a_only_reveals_a_entry_and_denies_b(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_two_vip_fingerprint(context, pg_engine, seed=9121)

    denied = _reveal(client, context, "analyst_grant", incident_id, detection_id, index=1)
    assert denied.status_code == 403
    assert PHONE_B not in denied.text

    allowed = _reveal(client, context, "analyst_grant", incident_id, detection_id, index=0)
    assert allowed.status_code == 200
    assert allowed.json()["value"] == PHONE

    denials = _denial_audits(pg_engine, context["user_ids"]["analyst_grant"])
    assert len(denials) == 1
    assert denials[0].details["entry_vip_id"] == str(context["vip_b"])
    assert denials[0].details["reason"] == "insufficient_reveal_permission"
    successes = _reveal_audits(pg_engine, context["user_ids"]["analyst_grant"])
    assert len(successes) == 1
    assert successes[0].details["entry_vip_id"] == str(context["vip_a"])


@DB_REQUIRED
def test_two_vip_grant_b_only_reveals_b_entry_and_denies_a(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_two_vip_fingerprint(context, pg_engine, seed=9122)

    denied = _reveal(client, context, "analyst_grant_b", incident_id, detection_id, index=0)
    assert denied.status_code == 403

    allowed = _reveal(client, context, "analyst_grant_b", incident_id, detection_id, index=1)
    assert allowed.status_code == 200
    assert allowed.json()["value"] == PHONE_B

    denials = _denial_audits(pg_engine, context["user_ids"]["analyst_grant_b"])
    assert len(denials) == 1
    assert denials[0].details["entry_vip_id"] == str(context["vip_a"])


@DB_REQUIRED
def test_two_vip_no_grant_denies_both_and_admin_allows_both(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_two_vip_fingerprint(context, pg_engine, seed=9123)

    assert _reveal(client, context, "analyst", incident_id, detection_id, index=0).status_code == 403
    assert _reveal(client, context, "analyst", incident_id, detection_id, index=1).status_code == 403
    denials = _denial_audits(pg_engine, context["user_ids"]["analyst"])
    assert [row.details["entry_vip_id"] for row in denials] == [str(context["vip_a"]), str(context["vip_b"])]

    assert _reveal(client, context, "admin", incident_id, detection_id, index=0).json()["value"] == PHONE
    assert _reveal(client, context, "admin", incident_id, detection_id, index=1).json()["value"] == PHONE_B


@DB_REQUIRED
def test_two_vip_detail_revealable_is_per_entry_and_matched_vip_stripped(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_two_vip_fingerprint(context, pg_engine, seed=9124)

    scoped = client.get(f"/incidents/{incident_id}", headers=_auth(context, "analyst_grant"))
    assert scoped.status_code == 200
    assert PHONE not in scoped.text
    assert PHONE_B not in scoped.text
    row = [item for item in scoped.json()["detections"] if item["id"] == str(detection_id)][0]
    assert row["revealable"] == [True, False]
    assert row["details"]["matched"][0]["vip_id"] == str(context["vip_a"])
    assert "vip_id" not in row["details"]["matched"][1]
    assert row["details"]["matched"][1]["kind"] == "phone"
    assert row["details"]["matched"][1]["masked"] == PHONE_B_MASKED

    scoped_b = client.get(f"/incidents/{incident_id}", headers=_auth(context, "analyst_grant_b"))
    assert scoped_b.status_code == 200
    row_b = [item for item in scoped_b.json()["detections"] if item["id"] == str(detection_id)][0]
    assert row_b["revealable"] == [False, True]
    assert "vip_id" not in row_b["details"]["matched"][0]
    assert row_b["details"]["matched"][1]["vip_id"] == str(context["vip_b"])

    admin = client.get(f"/incidents/{incident_id}", headers=_auth(context, "admin"))
    assert admin.status_code == 200
    row_admin = [item for item in admin.json()["detections"] if item["id"] == str(detection_id)][0]
    assert row_admin["revealable"] == [True, True]
    assert [entry["vip_id"] for entry in row_admin["details"]["matched"]] == [
        str(context["vip_a"]),
        str(context["vip_b"]),
    ]


@DB_REQUIRED
def test_legacy_matched_entry_without_vip_uses_detection_rule(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item_id = _create_item(session, f"legacy call {PHONE}", 9151, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        details = {
            "matched": [
                {
                    "kind": "phone",
                    "salt_id": "t1",
                    "masked": PHONE_MASKED,
                    "enc": SERVICE.encrypt(PHONE),
                }
            ]
        }
        detection = _create_detection(
            session,
            context["created"],
            item_id=item_id,
            vip_id=context["vip_a"],
            detector="leak_fingerprint_match",
            model_version="leak-fingerprint-v1",
            details=details,
        )
        session.commit()
        incident_id, detection_id = incident.id, detection.id

    granted = _reveal(client, context, "analyst_grant", incident_id, detection_id)
    assert granted.status_code == 200
    assert granted.json()["value"] == PHONE
    denied = _reveal(client, context, "analyst", incident_id, detection_id)
    assert denied.status_code == 403


@DB_REQUIRED
def test_invalid_matched_entry_vip_fails_closed_with_denial_audit(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    with Session(pg_engine) as session:
        item_id = _create_item(session, f"invalid vip call {PHONE}", 9152, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        details = {
            "matched": [
                {
                    "vip_id": "not-a-uuid",
                    "kind": "phone",
                    "salt_id": "t1",
                    "masked": PHONE_MASKED,
                    "enc": SERVICE.encrypt(PHONE),
                }
            ]
        }
        detection = _create_detection(
            session,
            context["created"],
            item_id=item_id,
            vip_id=context["vip_a"],
            detector="leak_fingerprint_match",
            model_version="leak-fingerprint-v1",
            details=details,
        )
        session.commit()
        incident_id, detection_id = incident.id, detection.id

    for role in ("admin", "analyst_grant"):
        response = _reveal(client, context, role, incident_id, detection_id)
        assert response.status_code == 403
        assert PHONE not in response.text

    denials = _denial_audits(pg_engine, context["user_ids"]["admin"])
    assert len(denials) == 1
    assert denials[0].details["entry_vip_id"] == "not-a-uuid"
    assert denials[0].details["reason"] == "invalid_entry_vip_id"


@DB_REQUIRED
def test_no_grant_and_viewer_get_403_before_index(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    incident_id, detection_id, _item_id = _setup_leak(context, pg_engine, seed=9103)

    no_grant = _reveal(client, context, "analyst", incident_id, detection_id, index=99)
    assert no_grant.status_code == 403

    viewer = _reveal(client, context, "viewer", incident_id, detection_id)
    assert viewer.status_code == 403

    assert _reveal_audits(pg_engine, context["user_ids"]["analyst"]) == []
    assert _reveal_audits(pg_engine, context["user_ids"]["viewer"]) == []


@DB_REQUIRED
def test_out_of_scope_and_missing_detection_get_generic_404(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_leak(context, pg_engine, seed=9104)

    outsider = _reveal(client, context, "outsider", incident_id, detection_id)
    assert outsider.status_code == 404

    missing_detection = _reveal(client, context, "admin", incident_id, uuid.uuid4())
    assert missing_detection.status_code == 404

    unknown_id = uuid.uuid4()
    missing_incident = _reveal(client, context, "outsider", unknown_id, detection_id)
    assert missing_incident.status_code == 404
    assert outsider.json()["detail"] == f"incident {incident_id} not found"
    assert missing_incident.json()["detail"] == f"incident {unknown_id} not found"


@DB_REQUIRED
def test_index_out_of_range_is_404_after_grant(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    incident_id, detection_id, _item_id = _setup_leak(context, pg_engine, seed=9105)

    high = _reveal(client, context, "admin", incident_id, detection_id, index=99)
    assert high.status_code == 404
    negative = _reveal(client, context, "admin", incident_id, detection_id, index=-1)
    assert negative.status_code == 404


@DB_REQUIRED
def test_tampered_and_unknown_kid_are_generic_409(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        incident_ids = []
        detection_ids = []
        for seed, mutate in ((9106, "tamper"), (9107, "kid")):
            item_id = _create_item(session, f"tamper item {seed}", seed, context["created"])
            incident = _create_incident(session, item_id, context["vip_a"], context["created"])
            details = _leak_details()
            envelope = copy.deepcopy(details["findings"][0]["enc"])
            if mutate == "tamper":
                raw = bytearray(base64.b64decode(envelope["c"]))
                raw[0] ^= 1
                envelope["c"] = base64.b64encode(bytes(raw)).decode()
            else:
                envelope["kid"] = "unknown-kid"
            details["findings"][0]["enc"] = envelope
            detection = _create_detection(session, context["created"], item_id=item_id, details=details)
            incident_ids.append(incident.id)
            detection_ids.append(detection.id)
        session.commit()

    for incident_id, detection_id in zip(incident_ids, detection_ids, strict=True):
        response = _reveal(client, context, "admin", incident_id, detection_id)
        assert response.status_code == 409
        assert response.json() == {"detail": "encrypted value cannot be decrypted"}
        assert PHONE not in response.text
        assert "unknown-kid" not in response.text


@DB_REQUIRED
def test_detail_is_masked_only_and_revealable_is_server_computed(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_leak(context, pg_engine, seed=9108)

    for role, expected in (("admin", True), ("analyst_grant", True), ("analyst", False), ("viewer", False)):
        response = client.get(f"/incidents/{incident_id}", headers=_auth(context, role))
        assert response.status_code == 200
        body_text = response.text
        assert PHONE not in body_text
        assert "9876543210" not in body_text
        assert '"enc"' not in body_text
        rows = [row for row in response.json()["detections"] if row["id"] == str(detection_id)]
        assert len(rows) == 1
        assert rows[0]["revealable"] == [expected]
        assert rows[0]["spans"] == []
        assert rows[0]["details"]["findings"][0]["masked"] == PHONE_MASKED
        assert "enc" not in rows[0]["details"]["findings"][0]

    with Session(pg_engine) as session:
        stored = session.get(Detection, detection_id)
        assert stored is not None
        assert stored.details["findings"][0]["enc"]["kid"] == "k1"

    listing = client.get("/incidents", headers=_auth(context, "admin"))
    assert listing.status_code == 200
    assert PHONE not in listing.text
    assert '"enc"' not in listing.text


@DB_REQUIRED
def test_account_incident_reveal_requires_attachment(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_id = _create_item(session, "account reveal item", 9109, context["created"])
        item = session.get(Item, item_id)
        assert item is not None
        assert item.account_id is not None
        incident = _create_account_incident(session, item.account_id, context["vip_a"], context["created"])
        # Item-scoped leak detection: not attached to the account incident.
        floating = _create_detection(session, context["created"], item_id=item_id)
        attached_details = _fingerprint_details()
        attached_details["matched"][0]["vip_id"] = str(context["vip_a"])
        attached = _create_detection(
            session,
            context["created"],
            account_id=item.account_id,
            vip_id=context["vip_a"],
            detector="leak_fingerprint_match",
            model_version="leak-fingerprint-v1",
            details=attached_details,
        )
        wrong_vip = _create_detection(
            session,
            context["created"],
            account_id=item.account_id,
            vip_id=context["vip_b"],
            detector="leak_fingerprint_match",
            model_version="leak-fingerprint-v2",
            details=attached_details,
        )
        session.commit()
        incident_id, floating_id, attached_id, wrong_id = incident.id, floating.id, attached.id, wrong_vip.id

    assert _reveal(client, context, "admin", incident_id, floating_id).status_code == 404
    assert _reveal(client, context, "admin", incident_id, wrong_id).status_code == 404
    ok = _reveal(client, context, "admin", incident_id, attached_id)
    assert ok.status_code == 200
    assert ok.json()["value"] == PHONE


@DB_REQUIRED
def test_leak_item_text_masked_in_list_detail_and_status_responses(
    client: TestClient, context: dict[str, Any], pg_engine
) -> None:
    incident_id, detection_id, _item_id = _setup_leak(context, pg_engine, seed=9131)

    listing = client.get("/incidents", headers=_auth(context, "admin"))
    assert listing.status_code == 200
    assert PHONE not in listing.text
    assert "9876543210" not in listing.text

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "analyst_grant"))
    assert detail.status_code == 200
    assert PHONE not in detail.text
    assert "9876543210" not in detail.text
    assert "[masked]" in detail.json()["incident"]["item"]["text"]
    row = [item for item in detail.json()["detections"] if item["id"] == str(detection_id)][0]
    assert row["spans"] == []

    status = client.post(
        f"/incidents/{incident_id}/status",
        json={"status": "under_review"},
        headers=_auth(context, "analyst_grant"),
    )
    assert status.status_code == 200
    assert PHONE not in status.text
    assert "9876543210" not in status.text


@DB_REQUIRED
def test_non_leak_item_text_unchanged(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    text = "call 9876543210 about the protest tomorrow"
    with Session(pg_engine) as session:
        item_id = _create_item(session, text, 9132, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        session.commit()
        incident_id = incident.id

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "admin"))
    assert detail.status_code == 200
    assert detail.json()["incident"]["item"]["text"] == text


@DB_REQUIRED
def test_attached_leak_item_text_masked_in_detail(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        main_item_id = _create_item(session, "main ordinary item", 9133, context["created"])
        incident = _create_incident(session, main_item_id, context["vip_a"], context["created"])
        attached_item_id = _create_item(session, f"attached call {PHONE} here", 9134, context["created"])
        _create_detection(session, context["created"], item_id=attached_item_id)
        session.add(IncidentItem(incident_id=incident.id, item_id=attached_item_id, item_risk=0.5))
        session.commit()
        incident_id = incident.id

    detail = client.get(f"/incidents/{incident_id}", headers=_auth(context, "admin"))
    assert detail.status_code == 200
    assert PHONE not in detail.text
    assert "9876543210" not in detail.text
    attached = detail.json()["attached_items"]
    assert len(attached) == 1
    assert attached[0]["item"]["text"] == "attached call +[masked] here"


@DB_REQUIRED
def test_aad_transplant_between_findings_is_409(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_id = _create_item(session, f"aad item {PHONE}", 9141, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        details = {
            "findings": [
                {
                    "type": "mobile",
                    "masked": PHONE_MASKED,
                    "enc": SERVICE.encrypt(
                        PHONE, aad=entry_aad(item_id, "leak_pattern", InputVariant.TEXT, 0, "mobile")
                    ),
                    "count": 1,
                    "hashes": {"t1": "0" * 64},
                },
                {
                    "type": "mobile",
                    "masked": PHONE_B_MASKED,
                    "enc": SERVICE.encrypt(
                        PHONE_B, aad=entry_aad(item_id, "leak_pattern", InputVariant.TEXT, 1, "mobile")
                    ),
                    "count": 1,
                    "hashes": {"t1": "1" * 64},
                },
            ]
        }
        detection = _create_detection(session, context["created"], item_id=item_id, details=details)
        session.commit()
        incident_id, detection_id = incident.id, detection.id

    ok = _reveal(client, context, "admin", incident_id, detection_id, index=0)
    assert ok.status_code == 200
    assert ok.json()["value"] == PHONE

    with Session(pg_engine) as session:
        stored = session.get(Detection, detection_id)
        assert stored is not None
        transplanted = copy.deepcopy(stored.details)
        transplanted["findings"][1]["enc"] = copy.deepcopy(stored.details["findings"][0]["enc"])
        stored.details = transplanted
        session.commit()

    swapped = _reveal(client, context, "admin", incident_id, detection_id, index=1)
    assert swapped.status_code == 409
    assert swapped.json() == {"detail": "encrypted value cannot be decrypted"}


@DB_REQUIRED
def test_aad_transplant_across_items_is_409(client: TestClient, context: dict[str, Any], pg_engine) -> None:
    with Session(pg_engine) as session:
        item_id = _create_item(session, f"aad victim {PHONE}", 9142, context["created"])
        incident = _create_incident(session, item_id, context["vip_a"], context["created"])
        other_item_id = _create_item(session, f"aad other {PHONE_B}", 9143, context["created"])
        other_details = {
            "findings": [
                {
                    "type": "mobile",
                    "masked": PHONE_B_MASKED,
                    "enc": SERVICE.encrypt(
                        PHONE_B, aad=entry_aad(other_item_id, "leak_pattern", InputVariant.TEXT, 0, "mobile")
                    ),
                    "count": 1,
                    "hashes": {"t1": "0" * 64},
                }
            ]
        }
        other_detection = _create_detection(
            session, context["created"], item_id=other_item_id, details=copy.deepcopy(other_details)
        )
        details = {
            "findings": [
                {
                    "type": "mobile",
                    "masked": PHONE_MASKED,
                    "enc": SERVICE.encrypt(
                        PHONE, aad=entry_aad(item_id, "leak_pattern", InputVariant.TEXT, 0, "mobile")
                    ),
                    "count": 1,
                    "hashes": {"t1": "0" * 64},
                }
            ]
        }
        detection = _create_detection(session, context["created"], item_id=item_id, details=details)
        session.commit()
        incident_id, detection_id = incident.id, detection.id
        other_enc = other_detection.details["findings"][0]["enc"]

    with Session(pg_engine) as session:
        stored = session.get(Detection, detection_id)
        assert stored is not None
        transplanted = copy.deepcopy(stored.details)
        transplanted["findings"][0]["enc"] = copy.deepcopy(other_enc)
        stored.details = transplanted
        session.commit()

    swapped = _reveal(client, context, "admin", incident_id, detection_id, index=0)
    assert swapped.status_code == 409
    assert swapped.json() == {"detail": "encrypted value cannot be decrypted"}


@DB_REQUIRED
def test_serialized_db_row_from_draft_contains_no_raw(context: dict[str, Any], pg_engine) -> None:
    text = "call 9876543210 mail victim@example.test now"
    draft = leak_draft_from_findings(extract_leak_findings(text), encryption=SERVICE)
    assert draft is not None
    with Session(pg_engine) as session:
        item_id = _create_item(session, "draft persistence item", 9110, context["created"])
        detection = Detection(
            scope=DetectionScope.ITEM,
            item_id=item_id,
            detector=draft.detector,
            model_version=draft.model_version,
            input_variant=draft.input_variant,
            score=draft.score,
            label=draft.label,
            spans=draft.spans,
            details=draft.details,
        )
        session.add(detection)
        session.flush()
        context["created"]["detections"].append(detection.id)
        session.commit()
        detection_id = detection.id

    with Session(pg_engine) as session:
        stored = session.get(Detection, detection_id)
        assert stored is not None
        serialized = json.dumps({"spans": stored.spans, "details": stored.details})
        for raw in ("9876543210", PHONE, "victim@example.test", "victim"):
            assert raw not in serialized
        for entry in stored.details["findings"]:
            assert SERVICE.decrypt(entry["enc"]) in {PHONE, "victim@example.test"}
            assert entry["masked"]
