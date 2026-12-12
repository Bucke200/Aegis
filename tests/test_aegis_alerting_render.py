"""Tests for database-backed alert rendering and leak snippet suppression."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from aegis.alerting.render import masked_snippet, render_alert
from aegis.common.models.collected import Account, Item, ItemVip
from aegis.common.models.enums import (
    AlertKind,
    DiscoveredVia,
    IncidentSubject,
    ItemType,
    MatchSource,
    Severity,
    Source,
)
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import Alert
from aegis.common.models.reference import VIP
from aegis.pipeline.scoring import DetectorScore, VipLink, build_explanation

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def test_masked_snippet_masks_and_truncates() -> None:
    snippet = masked_snippet(["violent_threat"], "call 9876543210 " + "x" * 400)

    assert snippet is not None
    assert "9876543210" not in snippet
    assert len(snippet) <= 280


def test_masked_snippet_is_none_for_leak() -> None:
    assert masked_snippet(["leak"], "call 9876543210") is None
    assert masked_snippet(["doxxing"], "") is None
    assert masked_snippet(None, None) is None


def test_masked_snippet_uses_preview_grade_masking() -> None:
    secret = "AKIA" + "TESTFAKE12345678"
    snippet = masked_snippet(
        ["violent_threat"],
        f"call 9876543221 mail victim@example.test pan ABCPE1234F key {secret}",
    )

    assert snippet is not None
    assert "98XXXXXX21" in snippet
    assert "9876543221" not in snippet
    assert "v***@example.test" in snippet
    assert "victim@example.test" not in snippet
    assert "ABXXXXXX4F" in snippet
    assert "ABCPE1234F" not in snippet
    assert secret not in snippet
    assert "[masked]" in snippet


def _cleanup(
    engine: Engine,
    vip_id: uuid.UUID | None,
    item_ids: list[uuid.UUID],
    incident_ids: list[uuid.UUID],
    account_id: uuid.UUID | None,
) -> None:
    with Session(engine) as session:
        session.rollback()
        if incident_ids:
            session.execute(delete(IncidentVip).where(IncidentVip.incident_id.in_(incident_ids)))
            session.execute(delete(Incident).where(Incident.id.in_(incident_ids)))
        if item_ids:
            session.execute(delete(Item).where(Item.id.in_(item_ids)))
        if account_id is not None:
            session.execute(delete(Account).where(Account.id == account_id))
        if vip_id is not None:
            session.execute(delete(Alert).where(Alert.vip_id == vip_id))
            session.execute(delete(VIP).where(VIP.id == vip_id))
        session.commit()


@DB_REQUIRED
def test_render_uses_database_fields_and_masks_snippet(pg_engine: Engine) -> None:
    vip_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip = VIP(name=f"Render VIP {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            account = Account(
                source=Source.TELEGRAM,
                platform_account_id=uuid.uuid4().hex,
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=uuid.uuid4().hex,
                dedup_key=uuid.uuid4().hex,
                account_id=account.id,
                item_type=ItemType.POST,
                text="threaten them, call 9876543210 or victim@example.test " + "again " * 80,
                collected_at=datetime(2026, 10, 13, 11, 0, tzinfo=UTC),
            )
            session.add(item)
            session.flush()
            item_id = item.id
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=Severity.HIGH,
                threat_types=["violent_threat"],
                explanation="High risk 0.81; signals: text_lexicon (0.90).",
                created_at=datetime(2026, 10, 13, 11, 5, tzinfo=UTC),
            )
            session.add(incident)
            session.flush()
            incident_id = incident.id
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip.id))
            session.commit()

            rendered = render_alert(session, incident.id, dashboard_base_url="http://localhost:5173/")
            assert rendered["severity"] == "high"
            assert rendered["vip_names"] == [vip.name]
            assert rendered["vip_ids"] == [str(vip.id)]
            assert rendered["threat_types"] == ["violent_threat"]
            assert rendered["explanation"] == "High risk 0.81; signals: text_lexicon (0.90)."
            assert rendered["platform"] == "telegram"
            assert rendered["detected_at"].startswith("2026-10-13T11:05:00")
            assert rendered["dashboard_url"] == f"http://localhost:5173/incidents/{incident.id}"
            assert rendered["snippet"] is not None
            assert "9876543210" not in rendered["snippet"]
            assert "victim@example.test" not in rendered["snippet"]
            assert len(rendered["snippet"]) <= 280
    finally:
        _cleanup(
            pg_engine,
            vip_id,
            [item_id] if item_id is not None else [],
            [incident_id] if incident_id is not None else [],
            account_id,
        )


@DB_REQUIRED
def test_render_for_leak_incident_has_no_snippet(pg_engine: Engine) -> None:
    vip_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip = VIP(name=f"Leak VIP {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=uuid.uuid4().hex,
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                text="leaked phone 9876543210 and mail victim@example.test",
            )
            session.add(item)
            session.flush()
            item_id = item.id
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=Severity.CRITICAL,
                threat_types=["leak"],
                explanation="Critical risk 1.00; signals: leak_pattern (1.00).",
            )
            session.add(incident)
            session.flush()
            incident_id = incident.id
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip.id))
            session.commit()

            rendered = render_alert(session, incident.id, dashboard_base_url="http://localhost:5173")
            assert rendered["snippet"] is None
            dumped = json.dumps(rendered)
            assert "9876543210" not in dumped
            assert "victim@example.test" not in dumped
            assert "leaked phone" not in dumped
    finally:
        _cleanup(
            pg_engine,
            vip_id,
            [item_id] if item_id is not None else [],
            [incident_id] if incident_id is not None else [],
            None,
        )


@DB_REQUIRED
def test_render_redacts_other_vip_names_from_the_snippet(pg_engine: Engine) -> None:
    vip_a_id: uuid.UUID | None = None
    vip_b_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip_a = VIP(name="Snippet Alpha")
            vip_b = VIP(name="Snippet Beta")
            session.add_all([vip_a, vip_b])
            session.flush()
            vip_a_id, vip_b_id = vip_a.id, vip_b.id
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=uuid.uuid4().hex,
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                text="threat against snippet alpha and Snippet Beta",
            )
            session.add(item)
            session.flush()
            item_id = item.id
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=Severity.HIGH,
                threat_types=["violent_threat"],
                explanation="High risk 0.81; signals: text_lexicon (0.90).",
            )
            session.add(incident)
            session.flush()
            incident_id = incident.id
            session.add_all(
                [
                    IncidentVip(incident_id=incident.id, vip_id=vip_a.id),
                    IncidentVip(incident_id=incident.id, vip_id=vip_b.id),
                ]
            )
            alert = Alert(
                incident_ids=[incident.id],
                group_key=f"{vip_b.id}:unspecified:violent_threat",
                vip_id=vip_b.id,
                severity=Severity.HIGH,
                threat_type="violent_threat",
                kind=AlertKind.IMMEDIATE,
            )
            session.add(alert)
            session.commit()

            rendered = render_alert(session, incident.id, alert, dashboard_base_url="http://localhost:5173")
            assert rendered["snippet"] is not None
            assert "snippet alpha" not in rendered["snippet"]
            assert "Snippet Alpha" not in rendered["snippet"]
            assert "[other VIP]" in rendered["snippet"]
            assert "Snippet Beta" in rendered["snippet"]

            fallback = render_alert(session, incident.id, dashboard_base_url="http://localhost:5173")
            assert fallback["snippet"] is not None
            assert "snippet alpha" in fallback["snippet"]
            assert "Snippet Beta" in fallback["snippet"]
    finally:
        _cleanup(pg_engine, vip_b_id, [item_id] if item_id is not None else [], [], None)
        _cleanup(
            pg_engine,
            vip_a_id,
            [],
            [incident_id] if incident_id is not None else [],
            None,
        )


@DB_REQUIRED
def test_render_hides_a_vip_the_incident_does_not_link(pg_engine: Engine) -> None:
    """A VIP the item links but the incident does not must not reach the alert.

    The scorer names every VIP an item links in the explanation, while an
    incident links only the VIPs at or above the incident threshold, so the
    explanation and the item text of an incident can name a VIP that has no
    incident link. The rows are built directly to that state because the
    threshold itself is the scoring rule and is covered by the scoring tests.
    """

    vip_a_id: uuid.UUID | None = None
    vip_b_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip_a = VIP(name="Threshold Alpha")
            vip_b = VIP(name="Threshold Beta")
            session.add_all([vip_a, vip_b])
            session.flush()
            vip_a_id, vip_b_id = vip_a.id, vip_b.id
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=uuid.uuid4().hex,
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                text="threat against Threshold Alpha and Threshold Beta",
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(
                ItemVip(
                    item_id=item.id,
                    vip_id=vip_b.id,
                    match_confidence=0.4,
                    match_source=MatchSource.ALIAS,
                    matched_value=vip_b.name,
                )
            )
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=Severity.HIGH,
                threat_types=["violent_threat"],
                explanation=build_explanation(
                    [DetectorScore(detector="text_lexicon", score=0.9)],
                    [
                        VipLink(vip_id=vip_a.id, name=vip_a.name),
                        VipLink(vip_id=vip_b.id, name=vip_b.name),
                    ],
                    risk=0.81,
                    severity="high",
                    followers=0,
                    engagement_total=42,
                ),
            )
            session.add(incident)
            session.flush()
            incident_id = incident.id
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip_a.id))
            alert = Alert(
                incident_ids=[incident.id],
                group_key=f"{vip_a.id}:unspecified:violent_threat",
                vip_id=vip_a.id,
                severity=Severity.HIGH,
                threat_type="violent_threat",
                kind=AlertKind.IMMEDIATE,
            )
            session.add(alert)
            session.commit()

            rendered = render_alert(session, incident.id, alert, dashboard_base_url="http://localhost:5173")
            assert rendered["vip_names"] == [vip_a.name]
            assert vip_a.name in rendered["explanation"]
            assert vip_b.name not in rendered["explanation"]
            assert "[other VIP]" in rendered["explanation"]
            assert rendered["snippet"] is not None
            assert vip_a.name in rendered["snippet"]
            assert vip_b.name not in rendered["snippet"]
            assert "[other VIP]" in rendered["snippet"]
    finally:
        _cleanup(pg_engine, vip_b_id, [item_id] if item_id is not None else [], [], None)
        _cleanup(
            pg_engine,
            vip_a_id,
            [],
            [incident_id] if incident_id is not None else [],
            None,
        )


@DB_REQUIRED
def test_render_restricts_vips_to_alert_vip(pg_engine: Engine) -> None:
    suffix = uuid.uuid4().hex[:8]
    vip_a_id: uuid.UUID | None = None
    vip_b_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip_a = VIP(name=f"Render A {suffix}")
            vip_b = VIP(name=f"Render B {suffix}")
            session.add_all([vip_a, vip_b])
            session.flush()
            vip_a_id, vip_b_id = vip_a.id, vip_b.id
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=uuid.uuid4().hex,
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                text="multi vip threat text",
            )
            session.add(item)
            session.flush()
            item_id = item.id
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=Severity.HIGH,
                threat_types=["violent_threat"],
                explanation=(
                    f"High risk 0.81; signals: text_lexicon (0.90); VIP: {vip_a.name}, {vip_b.name}; reach 42."
                ),
            )
            session.add(incident)
            session.flush()
            incident_id = incident.id
            session.add_all(
                [
                    IncidentVip(incident_id=incident.id, vip_id=vip_a.id),
                    IncidentVip(incident_id=incident.id, vip_id=vip_b.id),
                ]
            )
            alert = Alert(
                incident_ids=[incident.id],
                group_key=f"{vip_b.id}:unspecified:violent_threat",
                vip_id=vip_b.id,
                severity=Severity.HIGH,
                threat_type="violent_threat",
                kind=AlertKind.IMMEDIATE,
            )
            session.add(alert)
            session.commit()

            rendered = render_alert(session, incident.id, alert, dashboard_base_url="http://localhost:5173")
            assert rendered["vip_ids"] == [str(vip_b.id)]
            assert rendered["vip_names"] == [vip_b.name]
            assert vip_a.name not in rendered["title"]
            assert vip_a.name not in rendered["explanation"]
            assert vip_a.name not in rendered["summary"]
            assert vip_b.name in rendered["explanation"]
            assert vip_b.name in rendered["summary"]
            assert "[other VIP]" in rendered["explanation"]
            assert "[other VIP]" in rendered["summary"]

            fallback = render_alert(session, incident.id, dashboard_base_url="http://localhost:5173")
            assert set(fallback["vip_ids"]) == {str(vip_a.id), str(vip_b.id)}
            assert set(fallback["vip_names"]) == {vip_a.name, vip_b.name}
            assert vip_a.name in fallback["explanation"]
            assert vip_b.name in fallback["explanation"]
    finally:
        _cleanup(pg_engine, vip_b_id, [item_id] if item_id is not None else [], [], None)
        _cleanup(
            pg_engine,
            vip_a_id,
            [],
            [incident_id] if incident_id is not None else [],
            None,
        )
