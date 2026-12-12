"""Seed the E2E environment: admin users, one VIP with aliases, and a replay fixture.

Run from the repository root after migrations:

    uv run python frontend/e2e/seed.py
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select

from aegis.api.services.users import UserService
from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.db import session_scope
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    AlertKind,
    AliasKind,
    DetectionScope,
    DiscoveredVia,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
    ItemType,
    Sensitivity,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Detection, Incident, IncidentItem, IncidentVip
from aegis.common.models.ops import Alert, AlertDelivery, User
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias

FIXTURE_PATH = Path(__file__).resolve().parent / ".artifacts" / "incident.jsonl"
VIP_NAME = "E2E VIP"
SEEDED_ALERT_GROUP_KEY = "e2e-seeded-alert"
SEEDED_SUSPECT_PLATFORM_ID = "e2e-impersonator-account"
SEEDED_OFFICIAL_PLATFORM_ID = "e2e-official-account"
SEEDED_ITEM_DEDUP_KEY = "e2e-account-incident-item"
SEEDED_ATTACHED_TEXT = "E2E impersonator post asking for payment details"
THREAT_TEXT = "I will shoot e2e vip with a gun and bomb tomorrow at his house"
ADMIN_USERS = (
    ("e2e-admin@example.test", "e2e-admin-password", "E2E Admin"),
    ("e2e-mfa@example.test", "e2e-mfa-password", "E2E MFA"),
)


def seed_users() -> None:
    with session_scope() as session:
        service = UserService(session)
        for email, password, display_name in ADMIN_USERS:
            existing = session.execute(select(User).where(User.email == email)).scalar_one_or_none()
            if existing is None:
                service.create_user(
                    email=email,
                    password=password,
                    role=UserRole.ADMIN,
                    display_name=display_name,
                )


def seed_vip() -> None:
    with session_scope() as session:
        vip = session.execute(select(VIP).where(VIP.name == VIP_NAME)).scalar_one_or_none()
        if vip is None:
            vip = VIP(name=VIP_NAME, sensitivity=Sensitivity.HIGH)
            session.add(vip)
            session.flush()
        existing = {
            (row.alias, row.kind)
            for row in session.execute(select(VipAlias).where(VipAlias.vip_id == vip.id)).scalars()
        }
        for alias, kind in ((VIP_NAME, AliasKind.NAME), ("e2evip", AliasKind.NICKNAME)):
            if (alias, kind) not in existing:
                session.add(VipAlias(vip_id=vip.id, alias=alias, kind=kind))


def seed_alert() -> None:
    with session_scope() as session:
        vip = session.execute(select(VIP).where(VIP.name == VIP_NAME)).scalar_one_or_none()
        if vip is None:
            raise RuntimeError(f"seeded VIP '{VIP_NAME}' not found")
        seeded_ids = [
            row.id for row in session.execute(select(Alert).where(Alert.group_key == SEEDED_ALERT_GROUP_KEY)).scalars()
        ]
        for alert_id in seeded_ids:
            for delivery in session.execute(select(AlertDelivery).where(AlertDelivery.alert_id == alert_id)).scalars():
                session.delete(delivery)
            session.flush()
            alert = session.get(Alert, alert_id)
            if alert is not None:
                session.delete(alert)
        session.flush()
        session.add(
            Alert(
                incident_ids=[],
                group_key=SEEDED_ALERT_GROUP_KEY,
                vip_id=vip.id,
                severity=Severity.HIGH,
                threat_type="violent_threat",
                kind=AlertKind.IMMEDIATE,
            )
        )


def seed_account_incident() -> None:
    with session_scope() as session:
        vip = session.execute(select(VIP).where(VIP.name == VIP_NAME)).scalar_one_or_none()
        if vip is None:
            raise RuntimeError(f"seeded VIP '{VIP_NAME}' not found")
        suspect = session.execute(
            select(Account).where(
                Account.source == Source.TELEGRAM,
                Account.platform_account_id == SEEDED_SUSPECT_PLATFORM_ID,
            )
        ).scalar_one_or_none()
        if suspect is None:
            suspect = Account(
                source=Source.TELEGRAM,
                platform_account_id=SEEDED_SUSPECT_PLATFORM_ID,
                handle="e2e_fake_vip",
                display_name="E2E Fake VIP",
                bio="Seeded impersonator bio",
                followers=321,
                verified=False,
                avatar_object_key=None,
                self_labels=[],
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
                profile_hash="e2e-seeded-profile",
            )
            session.add(suspect)
            session.flush()
        seeded_item = session.execute(select(Item).where(Item.dedup_key == SEEDED_ITEM_DEDUP_KEY)).scalar_one_or_none()
        for incident in session.execute(
            select(Incident).where(
                Incident.subject_type == IncidentSubject.ACCOUNT,
                Incident.account_id == suspect.id,
                Incident.subject_vip_id == vip.id,
            )
        ).scalars():
            session.delete(incident)
        session.flush()
        if seeded_item is not None:
            for incident in session.execute(select(Incident).where(Incident.item_id == seeded_item.id)).scalars():
                session.delete(incident)
            session.flush()
        for detection in session.execute(
            select(Detection).where(
                Detection.account_id == suspect.id,
                Detection.vip_id == vip.id,
                Detection.detector == "impersonation",
            )
        ).scalars():
            session.delete(detection)
        session.flush()
        if seeded_item is not None:
            session.delete(seeded_item)
            session.flush()
        official = session.execute(
            select(OfficialAccount).where(
                OfficialAccount.vip_id == vip.id,
                OfficialAccount.source == Source.TELEGRAM,
                OfficialAccount.platform_account_id == SEEDED_OFFICIAL_PLATFORM_ID,
            )
        ).scalar_one_or_none()
        if official is None:
            official = OfficialAccount(
                vip_id=vip.id,
                source=Source.TELEGRAM,
                platform_account_id=SEEDED_OFFICIAL_PLATFORM_ID,
                handle="e2e_vip_official",
                display_name=VIP_NAME,
                bio="Seeded official bio",
                verification_evidence="seeded e2e verification",
            )
            session.add(official)
        now = datetime.now(UTC)
        account_incident = Incident(
            subject_type=IncidentSubject.ACCOUNT,
            account_id=suspect.id,
            subject_vip_id=vip.id,
            source=Source.TELEGRAM,
            language=None,
            risk_score=0.8899,
            severity=Severity.HIGH,
            threat_types=["impersonation"],
            explanation="Seeded impersonation account incident",
            scoring_config_version=1,
            status=IncidentStatus.NEW,
            created_at=now,
            updated_at=now,
        )
        session.add(account_incident)
        session.flush()
        session.add(IncidentVip(incident_id=account_incident.id, vip_id=vip.id))
        session.add(
            Detection(
                scope=DetectionScope.ACCOUNT,
                account_id=suspect.id,
                vip_id=vip.id,
                detector="impersonation",
                model_version="impersonation-v1",
                input_variant=InputVariant.TEXT,
                score=0.82,
                label="impersonation",
                spans=[],
                details={
                    "components": {"handle": 0.95, "display_name": 0.9, "metadata": 0.6, "avatar": 0.0, "bio": 0.75},
                    "weights": {"handle": 0.3, "display_name": 0.25, "metadata": 0.15, "avatar": 0.2, "bio": 0.1},
                    "discount": 1.0,
                    "threshold": vip.impersonation_threshold,
                    "prescreen_score": 0.65,
                    "state": "scored",
                },
                created_at=now,
            )
        )
        item = Item(
            dedup_key=SEEDED_ITEM_DEDUP_KEY,
            source=Source.TELEGRAM,
            platform_item_id="e2e-account-item-1",
            account_id=suspect.id,
            item_type=ItemType.POST,
            url="https://example.test/e2e-account-item",
            text=SEEDED_ATTACHED_TEXT,
            language="en",
            collected_at=now - timedelta(hours=2),
        )
        session.add(item)
        session.flush()
        session.add(
            IncidentItem(
                incident_id=account_incident.id,
                item_id=item.id,
                item_risk=0.66,
                attached_at=now - timedelta(hours=1),
            )
        )
        session.add(
            Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                language="en",
                risk_score=0.66,
                severity=Severity.MEDIUM,
                threat_types=["impersonation"],
                explanation="Seeded merged item incident",
                scoring_config_version=1,
                status=IncidentStatus.NEW,
                merged_into_id=account_incident.id,
                created_at=now - timedelta(hours=2),
                updated_at=now - timedelta(hours=1),
            )
        )
        session.flush()
        merged_incident = session.execute(
            select(Incident).where(Incident.item_id == item.id, Incident.subject_type == IncidentSubject.ITEM)
        ).scalar_one()
        session.add(IncidentVip(incident_id=merged_incident.id, vip_id=vip.id))


def write_fixture() -> None:
    items = generate(
        SyntheticConfig(
            seed=1234,
            campaign_accounts=1,
            impersonators=0,
            leaks=0,
            hinglish_threats=0,
            criticism=0,
            vip_name=VIP_NAME,
        )
    )
    payload = json.loads(items[0].model_dump_json())
    payload["content"]["text"] = THREAT_TEXT
    payload["author"]["followers"] = 1_000_000
    FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE_PATH.write_text(json.dumps(payload) + "\n", encoding="utf-8")


def main() -> int:
    seed_users()
    seed_vip()
    seed_alert()
    seed_account_incident()
    write_fixture()
    print(f"seeded E2E users, VIP '{VIP_NAME}', one alert, one account incident, and {FIXTURE_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
