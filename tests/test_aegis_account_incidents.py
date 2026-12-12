"""Account-incident builder, merge, scoring, suppression, and threshold tests (WP-26)."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from aegis.common.models.collected import Account, AccountVipScore, Item, ItemVip
from aegis.common.models.enums import (
    AliasKind,
    DetectionScope,
    DiscoveredVia,
    IncidentEventType,
    IncidentOutcome,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
    ItemType,
    MatchSource,
    ScoreState,
    Severity,
    Source,
    SuppressionScope,
    UserRole,
)
from aegis.common.models.incidents import (
    Campaign,
    Detection,
    Incident,
    IncidentEvent,
    IncidentItem,
    IncidentNote,
    IncidentVip,
)
from aegis.common.models.ops import SUPPRESSION_EXPIRY_DAYS, Outbox, SuppressionRule, User
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias
from aegis.pipeline import account_incidents
from aegis.pipeline.account_incidents import attach_item, upsert_account_incident
from aegis.pipeline.analysis import AnalysisContext, finalize_analysis
from aegis.pipeline.impersonation import finalize_account, recompute_row, reevaluate_threshold
from aegis.pipeline.scoring import VipLink

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

AVATAR = [1.0] + [0.0] * 511
BIO = [1.0] + [0.0] * 383


@dataclass
class _Tracker:
    vip_ids: list[uuid.UUID] = field(default_factory=list)
    account_ids: list[uuid.UUID] = field(default_factory=list)
    item_ids: list[uuid.UUID] = field(default_factory=list)
    incident_ids: list[uuid.UUID] = field(default_factory=list)
    user_ids: list[uuid.UUID] = field(default_factory=list)
    campaign_ids: list[uuid.UUID] = field(default_factory=list)


def _cleanup(pg_engine, tracker: _Tracker) -> None:
    with Session(pg_engine) as session:
        session.rollback()
        if tracker.incident_ids:
            session.execute(
                text("DELETE FROM outbox WHERE payload->>'incident_id' = ANY(:ids)"),
                {"ids": [str(value) for value in tracker.incident_ids]},
            )
            session.execute(delete(Incident).where(Incident.id.in_(tracker.incident_ids)))
        if tracker.item_ids:
            session.execute(
                text("DELETE FROM outbox WHERE payload->>'item_id' = ANY(:ids)"),
                {"ids": [str(value) for value in tracker.item_ids]},
            )
            session.execute(delete(Item).where(Item.id.in_(tracker.item_ids)))
        if tracker.account_ids:
            session.execute(
                text("DELETE FROM suppression_rules WHERE match->>'account_id' = ANY(:ids)"),
                {"ids": [str(value) for value in tracker.account_ids]},
            )
            session.execute(delete(Account).where(Account.id.in_(tracker.account_ids)))
        if tracker.campaign_ids:
            session.execute(delete(Campaign).where(Campaign.id.in_(tracker.campaign_ids)))
        if tracker.vip_ids:
            session.execute(delete(VIP).where(VIP.id.in_(tracker.vip_ids)))
        if tracker.user_ids:
            session.execute(delete(User).where(User.id.in_(tracker.user_ids)))
        session.commit()


def _vip(session: Session, tracker: _Tracker, *, threshold: float = 0.70) -> VIP:
    vip = VIP(name=f"Vip {uuid.uuid4().hex[:8]}", impersonation_threshold=threshold)
    session.add(vip)
    session.flush()
    tracker.vip_ids.append(vip.id)
    return vip


def _account(
    session: Session,
    tracker: _Tracker,
    *,
    followers: int = 1000,
    handle: str | None = None,
    profile_hash: str | None = "profile-hash-1",
    display_name: str | None = None,
) -> Account:
    suffix = uuid.uuid4().hex[:8]
    account = Account(
        source=Source.TELEGRAM,
        platform_account_id=f"suspect-{suffix}",
        handle=handle or f"suspect_{suffix}",
        display_name=display_name or "Suspect",
        followers=followers,
        profile_hash=profile_hash,
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    session.add(account)
    session.flush()
    tracker.account_ids.append(account.id)
    return account


def _item(
    session: Session,
    tracker: _Tracker,
    account: Account,
    vip: VIP,
    *,
    text_value: str = "item text",
    collected_at: datetime | None = None,
    match_confidence: float = 1.0,
) -> Item:
    suffix = uuid.uuid4().hex
    item = Item(
        dedup_key=suffix,
        source=Source.TELEGRAM,
        platform_item_id=suffix,
        account_id=account.id,
        item_type=ItemType.POST,
        text=text_value,
        collected_at=collected_at or datetime.now(UTC),
    )
    session.add(item)
    session.flush()
    session.add(
        ItemVip(
            item_id=item.id,
            vip_id=vip.id,
            match_confidence=match_confidence,
            match_source=MatchSource.ALIAS,
        )
    )
    session.flush()
    tracker.item_ids.append(item.id)
    return item


def _detection(
    session: Session,
    item: Item,
    detector: str,
    score: float,
    *,
    label: str | None = None,
    details: dict | None = None,
) -> Detection:
    detection = Detection(
        scope=DetectionScope.ITEM,
        item_id=item.id,
        detector=detector,
        model_version="test-v1",
        input_variant=InputVariant.TEXT,
        score=score,
        label=label,
        details=details or {},
    )
    session.add(detection)
    session.flush()
    return detection


def _score_row(
    session: Session,
    account: Account,
    vip: VIP,
    *,
    score: float = 0.80,
    state: ScoreState = ScoreState.SCORED,
    components: dict | None = None,
) -> AccountVipScore:
    row = AccountVipScore(
        account_id=account.id,
        vip_id=vip.id,
        state=state,
        prescreen_score=score,
        score=score,
        components=components or {},
        profile_hash=account.profile_hash,
        vip_config_version=vip.config_version,
    )
    session.add(row)
    session.flush()
    return row


def _user(session: Session, tracker: _Tracker) -> User:
    user = User(
        email=f"user-{uuid.uuid4().hex[:8]}@example.test",
        password_hash="x",
        role=UserRole.ANALYST,
    )
    session.add(user)
    session.flush()
    tracker.user_ids.append(user.id)
    return user


def _item_incident(
    session: Session,
    tracker: _Tracker,
    item: Item,
    vip: VIP,
    *,
    status: IncidentStatus = IncidentStatus.NEW,
    risk: float = 0.6,
    severity: Severity = Severity.MEDIUM,
    severity_manual: bool = False,
    assignee_id: uuid.UUID | None = None,
    campaign_id: uuid.UUID | None = None,
) -> Incident:
    from aegis.common.models.incidents import IncidentVip

    incident = Incident(
        subject_type=IncidentSubject.ITEM,
        item_id=item.id,
        source=item.source,
        risk_score=risk,
        severity=severity,
        severity_manual=severity_manual,
        threat_types=["harassment"],
        explanation="test item incident",
        scoring_config_version=1,
        status=status,
        assignee_id=assignee_id,
        campaign_id=campaign_id,
    )
    session.add(incident)
    session.flush()
    session.add(IncidentVip(incident_id=incident.id, vip_id=vip.id))
    session.flush()
    tracker.incident_ids.append(incident.id)
    return incident


def _open_account_incidents(session: Session, account_id: uuid.UUID, vip_id: uuid.UUID) -> list[Incident]:
    return list(
        session.execute(
            select(Incident).where(
                Incident.subject_type == IncidentSubject.ACCOUNT,
                Incident.account_id == account_id,
                Incident.subject_vip_id == vip_id,
                Incident.status.not_in([IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE]),
            )
        ).scalars()
    )


@DB_REQUIRED
def test_builder_creates_one_open_incident_and_backfills(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker, handle="copycat_asha")
            now = datetime.now(UTC)
            item_one = _item(session, tracker, account, vip, collected_at=now - timedelta(days=2))
            _detection(session, item_one, "text_intent_llm", 0.75, label="harassment")
            item_two = _item(session, tracker, account, vip, collected_at=now - timedelta(days=1))
            _item(session, tracker, account, vip, collected_at=now - timedelta(days=40))
            row = _score_row(session, account, vip, score=0.80)
            session.commit()

            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            session.flush()
            assert incident.subject_type is IncidentSubject.ACCOUNT
            assert incident.risk_score == pytest.approx(0.8899, abs=0.002)
            assert incident.severity is Severity.HIGH
            assert "copycat_asha" in (incident.explanation or "")
            attached = {
                item_row.item_id
                for item_row in session.execute(
                    select(IncidentItem).where(IncidentItem.incident_id == incident.id)
                ).scalars()
            }
            assert attached == {item_one.id, item_two.id}
            created_rows = list(
                session.execute(
                    select(Outbox).where(
                        Outbox.event_type == "incident.created",
                        Outbox.payload["incident_id"].astext == str(incident.id),
                    )
                ).scalars()
            )
            assert len(created_rows) == 1

            again = upsert_account_incident(session, account, vip, row)
            assert again is not None
            assert again.id == incident.id
            assert len(_open_account_incidents(session, account.id, vip.id)) == 1
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_builder_race_reselects_existing_open_incident(pg_engine, monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            competing = Incident(
                subject_type=IncidentSubject.ACCOUNT,
                account_id=account.id,
                subject_vip_id=vip.id,
                source=account.source,
                risk_score=0.5,
                severity=Severity.LOW,
                threat_types=["impersonation"],
                scoring_config_version=1,
            )
            session.add(competing)
            session.flush()
            from aegis.common.models.incidents import IncidentVip

            session.add(IncidentVip(incident_id=competing.id, vip_id=vip.id))
            session.flush()
            tracker.incident_ids.append(competing.id)
            session.commit()

            original = account_incidents.find_open_account_incident
            calls = {"count": 0}

            def flaky_find(sess: Session, account_id: uuid.UUID, vip_id: uuid.UUID) -> Incident | None:
                calls["count"] += 1
                if calls["count"] == 1:
                    return None
                return original(sess, account_id, vip_id)

            monkeypatch.setattr(account_incidents, "find_open_account_incident", flaky_find)
            result = upsert_account_incident(session, account, vip, row)
            assert result is not None
            assert result.id == competing.id
            assert len(_open_account_incidents(session, account.id, vip.id)) == 1
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_resolved_predecessor_links_new_incident(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            first = upsert_account_incident(session, account, vip, row)
            assert first is not None
            tracker.incident_ids.append(first.id)
            first.status = IncidentStatus.RESOLVED
            first.outcome = IncidentOutcome.REPORTED_TO_PLATFORM
            session.commit()

            second = upsert_account_incident(session, account, vip, row)
            assert second is not None
            assert second.id != first.id
            tracker.incident_ids.append(second.id)
            assert second.predecessor_id == first.id
            events = list(
                session.execute(
                    select(IncidentEvent).where(
                        IncidentEvent.incident_id == second.id,
                        IncidentEvent.event_type == IncidentEventType.PREDECESSOR,
                    )
                ).scalars()
            )
            assert len(events) == 1
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


def _suppression_setup(session: Session, tracker: _Tracker, *, expires_at: datetime | None):
    vip = _vip(session, tracker)
    account = _account(session, tracker, profile_hash="hash-active")
    row = _score_row(session, account, vip, score=0.80)
    session.add(
        SuppressionRule(
            scope=SuppressionScope.ACCOUNT,
            match={"account_id": str(account.id), "vip_id": str(vip.id), "profile_hash": "hash-active"},
            expires_at=expires_at,
            reason="false positive",
        )
    )
    detection = Detection(
        scope=DetectionScope.ACCOUNT,
        account_id=account.id,
        vip_id=vip.id,
        detector="impersonation",
        model_version="impersonation-v1",
        input_variant=InputVariant.TEXT,
        score=0.80,
    )
    session.add(detection)
    session.flush()
    session.commit()
    return vip, account, row, detection


@DB_REQUIRED
def test_suppression_blocks_builder_and_marks_detection(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip, account, row, detection = _suppression_setup(
                session, tracker, expires_at=datetime.now(UTC) + timedelta(days=90)
            )
            assert upsert_account_incident(session, account, vip, row, detection=detection) is None
            assert detection.details.get("suppressed") is True
            assert _open_account_incidents(session, account.id, vip.id) == []
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_suppression_expiry_and_profile_change_restore(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip, account, row, _detection_row = _suppression_setup(
                session, tracker, expires_at=datetime.now(UTC) - timedelta(days=1)
            )
            created = upsert_account_incident(session, account, vip, row)
            assert created is not None
            tracker.incident_ids.append(created.id)
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)

    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip, account, row, _detection_row = _suppression_setup(
                session, tracker, expires_at=datetime.now(UTC) + timedelta(days=90)
            )
            account.profile_hash = "hash-changed"
            session.commit()
            created = upsert_account_incident(session, account, vip, row)
            assert created is not None
            tracker.incident_ids.append(created.id)
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_suppression_with_null_profile_hash_blocks_builder(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker, profile_hash=None)
            row = _score_row(session, account, vip, score=0.80)
            prior = Incident(
                subject_type=IncidentSubject.ACCOUNT,
                account_id=account.id,
                subject_vip_id=vip.id,
                source=account.source,
                risk_score=0.9,
                severity=Severity.HIGH,
                threat_types=["impersonation"],
                scoring_config_version=1,
                status=IncidentStatus.FALSE_POSITIVE,
            )
            session.add(prior)
            session.flush()
            session.add(IncidentVip(incident_id=prior.id, vip_id=vip.id))
            tracker.incident_ids.append(prior.id)
            session.add(
                SuppressionRule(
                    scope=SuppressionScope.ACCOUNT,
                    match={"account_id": str(account.id), "vip_id": str(vip.id), "profile_hash": None},
                    expires_at=datetime.now(UTC) + timedelta(days=SUPPRESSION_EXPIRY_DAYS),
                    reason="false_positive account incident",
                )
            )
            detection = Detection(
                scope=DetectionScope.ACCOUNT,
                account_id=account.id,
                vip_id=vip.id,
                detector="impersonation",
                model_version="impersonation-v1",
                input_variant=InputVariant.TEXT,
                score=0.80,
            )
            session.add(detection)
            session.flush()
            session.commit()

            assert upsert_account_incident(session, account, vip, row, detection=detection) is None
            assert detection.details.get("suppressed") is True
            assert _open_account_incidents(session, account.id, vip.id) == []
            total = session.execute(
                select(func.count()).select_from(Incident).where(Incident.account_id == account.id)
            ).scalar_one()
            assert total == 1
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)

    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker, profile_hash=None)
            row = _score_row(session, account, vip, score=0.80)
            session.add(
                SuppressionRule(
                    scope=SuppressionScope.ACCOUNT,
                    match={"account_id": str(account.id), "vip_id": str(vip.id), "profile_hash": "hash-stored"},
                    expires_at=datetime.now(UTC) + timedelta(days=SUPPRESSION_EXPIRY_DAYS),
                    reason="false_positive account incident",
                )
            )
            session.commit()
            created = upsert_account_incident(session, account, vip, row)
            assert created is not None
            tracker.incident_ids.append(created.id)
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_merge_table_rows_assignee_and_campaign(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            assignee = _user(session, tracker)
            campaign_one = Campaign(vip_id=vip.id)
            campaign_two = Campaign(vip_id=vip.id)
            session.add_all([campaign_one, campaign_two])
            session.flush()
            tracker.campaign_ids.extend([campaign_one.id, campaign_two.id])
            now = datetime.now(UTC)
            item_a = _item(session, tracker, account, vip, collected_at=now - timedelta(days=4))
            _detection(session, item_a, "text_intent_llm", 0.75, label="harassment")
            item_b = _item(session, tracker, account, vip, collected_at=now - timedelta(days=3))
            _detection(session, item_b, "text_intent_llm", 0.75, label="harassment")
            item_c = _item(session, tracker, account, vip, collected_at=now - timedelta(days=2))
            _detection(session, item_c, "text_intent_llm", 0.75, label="harassment")
            item_d = _item(session, tracker, account, vip, collected_at=now - timedelta(days=1))
            _detection(session, item_d, "text_intent_llm", 0.75, label="harassment")
            incident_a = _item_incident(
                session, tracker, item_a, vip, assignee_id=assignee.id, campaign_id=campaign_one.id
            )
            incident_b = _item_incident(
                session,
                tracker,
                item_b,
                vip,
                status=IncidentStatus.UNDER_REVIEW,
                severity=Severity.MEDIUM,
                severity_manual=True,
                campaign_id=campaign_two.id,
            )
            incident_c = _item_incident(session, tracker, item_c, vip, status=IncidentStatus.RESOLVED)
            incident_d = _item_incident(session, tracker, item_d, vip, status=IncidentStatus.FALSE_POSITIVE)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()

            account_incident = upsert_account_incident(session, account, vip, row)
            assert account_incident is not None
            tracker.incident_ids.append(account_incident.id)
            session.flush()
            for merged in (incident_a, incident_b, incident_c, incident_d):
                assert merged.merged_into_id == account_incident.id
            assert incident_a.risk_score == pytest.approx(0.6, abs=0.001)
            assert incident_c.status is IncidentStatus.RESOLVED
            assert account_incident.assignee_id == assignee.id
            assert account_incident.campaign_id == campaign_one.id
            assert incident_b.campaign_id == campaign_two.id
            risks = {
                item_row.item_id: item_row.item_risk
                for item_row in session.execute(
                    select(IncidentItem).where(IncidentItem.incident_id == account_incident.id)
                ).scalars()
            }
            assert risks[item_a.id] == pytest.approx(0.624, abs=0.002)
            assert risks[item_b.id] == pytest.approx(0.55, abs=0.001)
            assert risks[item_c.id] == pytest.approx(0.624, abs=0.002)
            assert risks[item_d.id] == 0.0
            merged_events = session.execute(
                select(func.count())
                .select_from(IncidentEvent)
                .where(IncidentEvent.event_type == IncidentEventType.MERGED_INTO)
            ).scalar_one()
            attached_events = session.execute(
                select(func.count())
                .select_from(IncidentEvent)
                .where(
                    IncidentEvent.incident_id == account_incident.id,
                    IncidentEvent.event_type == IncidentEventType.ITEM_ATTACHED,
                )
            ).scalar_one()
            assert merged_events >= 4
            assert attached_events == 4
            assign_events = list(
                session.execute(
                    select(IncidentEvent).where(
                        IncidentEvent.incident_id == account_incident.id,
                        IncidentEvent.event_type == IncidentEventType.ASSIGN,
                    )
                ).scalars()
            )
            assert len(assign_events) == 1
            campaign_events = list(
                session.execute(
                    select(IncidentEvent).where(
                        IncidentEvent.incident_id == account_incident.id,
                        IncidentEvent.event_type == IncidentEventType.CAMPAIGN_LINKED,
                    )
                ).scalars()
            )
            assert len(campaign_events) == 1
            merged_outbox = list(
                session.execute(
                    select(Outbox).where(
                        Outbox.event_type == "incident.merged",
                        Outbox.payload["incident_id"].astext == str(incident_a.id),
                    )
                ).scalars()
            )
            assert len(merged_outbox) == 1
            assert merged_outbox[0].payload["merged_into_id"] == str(account_incident.id)
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_per_vip_item_risk_is_not_item_incident_max(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip_a = _vip(session, tracker)
            vip_b = _vip(session, tracker)
            account = _account(session, tracker)
            item = _item(session, tracker, account, vip_a, match_confidence=1.0)
            session.add(
                ItemVip(
                    item_id=item.id,
                    vip_id=vip_b.id,
                    match_confidence=0.4,
                    match_source=MatchSource.ALIAS,
                )
            )
            _detection(session, item, "text_intent_llm", 0.75, label="harassment")
            item_incident = _item_incident(session, tracker, item, vip_a, risk=0.624)
            row_b = _score_row(session, account, vip_b, score=0.80)
            session.commit()

            account_incident_b = upsert_account_incident(session, account, vip_b, row_b)
            assert account_incident_b is not None
            tracker.incident_ids.append(account_incident_b.id)
            assert item_incident.merged_into_id == account_incident_b.id
            attached = session.get(IncidentItem, (account_incident_b.id, item.id))
            assert attached is not None
            assert attached.item_risk == pytest.approx(0.4368, abs=0.002)
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_worked_check_capped_items_do_not_stack(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker, followers=999)
            for _index in range(11):
                item = _item(session, tracker, account, vip)
                _detection(session, item, "text_toxicity", 0.99)
                _detection(session, item, "text_intent_llm", 0.30, label="criticism")
            row = _score_row(session, account, vip, score=0.80)
            session.commit()

            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            session.flush()
            risks = [
                item_row.item_risk
                for item_row in session.execute(
                    select(IncidentItem).where(IncidentItem.incident_id == incident.id)
                ).scalars()
            ]
            assert len(risks) == 11
            assert max(risks) == pytest.approx(0.54, abs=0.001)
            assert incident.risk_score == pytest.approx(0.8653, abs=0.002)
            assert incident.severity is Severity.HIGH
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_solicitation_and_violent_overrides_when_attached(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            from aegis.pipeline.incidents import detector_scores, load_scoring_config
            from aegis.pipeline.scoring import VipLink, score_item

            vip = _vip(session, tracker)
            account = _account(session, tracker)
            item = _item(session, tracker, account, vip, text_value="send to fake@okhdfcbank")
            _detection(session, item, "solicitation", 1.0, label="upi")
            config = load_scoring_config(session)
            pre = score_item(
                config,
                detector_scores(session, item.id),
                [VipLink(vip_id=vip.id, sensitivity="normal", match_confidence=1.0)],
                followers=1000,
                engagement_total=0,
            )
            assert pre.override is None
            assert pre.item_risk < 0.30
            row = _score_row(session, account, vip, score=0.80)
            session.commit()

            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            assert incident.severity is Severity.CRITICAL
            assert incident.risk_score == 1.0
            assert "solicitation" in (incident.explanation or "")
            assert "solicitation" in (incident.threat_types or [])
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)

    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            item = _item(session, tracker, account, vip)
            _detection(
                session,
                item,
                "text_intent_llm",
                0.90,
                label="violent_threat",
                details={"specificity": {"location": "market"}},
            )
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            assert incident.severity is Severity.CRITICAL
            assert incident.risk_score == 1.0
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_false_positive_item_stays_zero_on_second_account_incident(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip_a = _vip(session, tracker)
            vip_b = _vip(session, tracker)
            account = _account(session, tracker)
            item = _item(session, tracker, account, vip_a)
            session.add(
                ItemVip(
                    item_id=item.id,
                    vip_id=vip_b.id,
                    match_confidence=1.0,
                    match_source=MatchSource.ALIAS,
                )
            )
            _detection(session, item, "solicitation", 1.0, label="upi")
            item_incident = _item_incident(session, tracker, item, vip_a, status=IncidentStatus.FALSE_POSITIVE)
            row_a = _score_row(session, account, vip_a, score=0.80)
            row_b = _score_row(session, account, vip_b, score=0.80)
            session.commit()

            incident_a = upsert_account_incident(session, account, vip_a, row_a)
            assert incident_a is not None
            tracker.incident_ids.append(incident_a.id)
            session.flush()
            assert item_incident.merged_into_id == incident_a.id
            attached_a = session.get(IncidentItem, (incident_a.id, item.id))
            assert attached_a is not None
            assert attached_a.item_risk == 0.0
            session.commit()

            incident_b = upsert_account_incident(session, account, vip_b, row_b)
            assert incident_b is not None
            tracker.incident_ids.append(incident_b.id)
            session.flush()
            attached_b = session.get(IncidentItem, (incident_b.id, item.id))
            assert attached_b is not None
            assert attached_b.item_risk == 0.0
            assert incident_b.severity is not Severity.CRITICAL
            assert incident_b.risk_score < 1.0
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


def _raised_threshold(session: Session, vip: VIP) -> None:
    vip.impersonation_threshold = 0.90
    vip.config_version += 1
    session.flush()


@DB_REQUIRED
def test_below_threshold_auto_resolves_untouched(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            session.commit()
            _raised_threshold(session, vip)
            assert reevaluate_threshold(session, row) is None
            session.flush()
            assert incident.status is IncidentStatus.RESOLVED
            assert incident.outcome is IncidentOutcome.BELOW_THRESHOLD
            events = list(
                session.execute(
                    select(IncidentEvent).where(
                        IncidentEvent.incident_id == incident.id,
                        IncidentEvent.event_type == IncidentEventType.STATUS_CHANGE,
                    )
                ).scalars()
            )
            assert len(events) == 1
            assert events[0].actor_id is None
            assert "config version" in (events[0].reason or "")
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_below_threshold_flags_touched_incidents(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            for variant in ("assigned", "notes", "critical", "medium_item"):
                vip = _vip(session, tracker)
                account = _account(session, tracker)
                user = _user(session, tracker) if variant == "assigned" else None
                row = _score_row(session, account, vip, score=0.80)
                session.commit()
                incident = upsert_account_incident(session, account, vip, row)
                assert incident is not None
                tracker.incident_ids.append(incident.id)
                if variant == "assigned":
                    incident.assignee_id = user.id  # type: ignore[union-attr]
                elif variant == "notes":
                    session.add(
                        IncidentNote(incident_id=incident.id, author_id=user.id if user else None, body="working")
                    )
                elif variant == "critical":
                    incident.severity = Severity.CRITICAL
                    incident.risk_score = 0.95
                elif variant == "medium_item":
                    item = _item(session, tracker, account, vip)
                    _detection(session, item, "text_intent_llm", 0.75, label="harassment")
                    attach_item(session, incident, item, vip)
                session.commit()
                _raised_threshold(session, vip)
                assert reevaluate_threshold(session, row) is None
                session.flush()
                assert incident.status is not IncidentStatus.RESOLVED, variant
                assert incident.below_threshold is True, variant
                session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_below_threshold_flags_manual_severity_incident(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            incident.severity_manual = True
            session.commit()
            _raised_threshold(session, vip)
            assert reevaluate_threshold(session, row) is None
            session.flush()
            assert incident.status is IncidentStatus.NEW
            assert incident.below_threshold is True
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_below_threshold_flag_clears_when_score_recrosses(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            user = _user(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            incident.assignee_id = user.id
            session.commit()
            _raised_threshold(session, vip)
            assert reevaluate_threshold(session, row) is None
            session.flush()
            assert incident.below_threshold is True
            vip.impersonation_threshold = 0.70
            vip.config_version += 1
            session.commit()
            detection = reevaluate_threshold(session, row)
            session.flush()
            assert detection is not None
            assert incident.below_threshold is False
            assert incident.status is IncidentStatus.NEW
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


def _finalize_scenario(session: Session, tracker: _Tracker):
    vip = VIP(name=f"Asha {uuid.uuid4().hex[:6]} Example", impersonation_threshold=0.70)
    session.add(vip)
    session.flush()
    tracker.vip_ids.append(vip.id)
    session.add(VipAlias(vip_id=vip.id, alias=vip.name, kind=AliasKind.NAME))
    session.add(
        OfficialAccount(
            vip_id=vip.id,
            source=Source.TELEGRAM,
            platform_account_id=f"official-{uuid.uuid4().hex[:8]}",
            handle="asha_example",
            display_name=vip.name,
            bio="official bio",
            bio_embedding=BIO,
            avatar_embedding=AVATAR,
            verified_at=datetime.now(UTC),
        )
    )
    account = Account(
        source=Source.TELEGRAM,
        platform_account_id=f"suspect-{uuid.uuid4().hex[:8]}",
        handle="asha_examp1e",
        display_name=vip.name,
        bio="official bio",
        bio_embedding=BIO,
        avatar_embedding=AVATAR,
        avatar_phash="0" * 16,
        followers=1000,
        profile_hash="hash-finalize",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    session.add(account)
    session.flush()
    tracker.account_ids.append(account.id)
    row = AccountVipScore(
        account_id=account.id,
        vip_id=vip.id,
        state=ScoreState.PENDING_EMBEDDINGS,
        prescreen_score=0.65,
        components={"handle": 1.0, "display_name": 1.0, "metadata": 1.0},
        profile_hash=account.profile_hash,
        vip_config_version=vip.config_version,
        pending_since=datetime.now(UTC),
    )
    session.add(row)
    session.flush()
    item = _item(session, tracker, account, vip)
    session.commit()
    return vip, account, row, item


@DB_REQUIRED
def test_finalize_emits_detection_and_builds_incident_once(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip, account, _row, _item_row = _finalize_scenario(session, tracker)
            emitted = finalize_account(session, account.id)
            session.commit()
            assert emitted == 1
            incidents = _open_account_incidents(session, account.id, vip.id)
            assert len(incidents) == 1
            tracker.incident_ids.append(incidents[0].id)
            detections = list(
                session.execute(
                    select(Detection).where(
                        Detection.detector == "impersonation",
                        Detection.account_id == account.id,
                    )
                ).scalars()
            )
            assert len(detections) == 1
            assert detections[0].details.get("profile_hash") == "hash-finalize"

            redelivered = finalize_account(session, account.id)
            session.commit()
            assert redelivered == 0
            assert len(_open_account_incidents(session, account.id, vip.id)) == 1

            row = session.get(AccountVipScore, (account.id, vip.id))
            assert row is not None
            recompute_row(session, row)
            session.commit()
            assert len(_open_account_incidents(session, account.id, vip.id)) == 1
            detections = list(
                session.execute(
                    select(Detection).where(
                        Detection.detector == "impersonation",
                        Detection.account_id == account.id,
                    )
                ).scalars()
            )
            assert len(detections) == 1
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_manual_severity_preserved_on_recompute(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip, account, _row, _item_row = _finalize_scenario(session, tracker)
            finalize_account(session, account.id)
            session.commit()
            incidents = _open_account_incidents(session, account.id, vip.id)
            assert len(incidents) == 1
            incident = incidents[0]
            tracker.incident_ids.append(incident.id)
            incident.severity = Severity.LOW
            incident.severity_manual = True
            session.commit()
            row = session.get(AccountVipScore, (account.id, vip.id))
            assert row is not None
            recompute_row(session, row)
            session.flush()
            assert incident.severity is Severity.LOW
            assert incident.severity_manual is True
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_capture_requests_created_attached_and_merged_not_recaptured(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            session.commit()
            captures = list(
                session.execute(
                    select(Outbox).where(
                        Outbox.event_type == "evidence.capture_requested",
                        Outbox.payload["incident_id"].astext == str(incident.id),
                    )
                ).scalars()
            )
            created = [row_ for row_ in captures if row_.payload.get("trigger") == "created"]
            assert len(created) == 1
            assert created[0].payload.get("subject_type") == "account"

            item = _item(session, tracker, account, vip)
            session.commit()
            attach_item(session, incident, item, vip)
            session.commit()
            captures = list(
                session.execute(
                    select(Outbox).where(
                        Outbox.event_type == "evidence.capture_requested",
                        Outbox.payload["incident_id"].astext == str(incident.id),
                    )
                ).scalars()
            )
            attached = [row_ for row_ in captures if row_.payload.get("trigger") == "item_attached"]
            assert len(attached) == 1
            assert attached[0].payload.get("item_id") == str(item.id)

            merged_item = _item(session, tracker, account, vip)
            item_incident = _item_incident(session, tracker, merged_item, vip)
            session.commit()
            attach_item(session, incident, merged_item, vip)
            session.commit()
            own_captures = list(
                session.execute(
                    select(Outbox).where(
                        Outbox.event_type == "evidence.capture_requested",
                        Outbox.payload["incident_id"].astext == str(item_incident.id),
                    )
                ).scalars()
            )
            assert own_captures == []
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


def _analysis_context(item: Item, vip: VIP) -> AnalysisContext:
    return AnalysisContext(
        item_id=item.id,
        text=item.text or "",
        vip_names=[vip.name],
        links=[
            VipLink(
                vip_id=vip.id,
                sensitivity=vip.sensitivity.value,
                match_confidence=1.0,
                name=vip.name,
                config_version=vip.config_version,
            )
        ],
        followers=1000,
        engagement_total=0,
        rescore=False,
        stage1_passes=False,
    )


@DB_REQUIRED
def test_finalize_after_flag_attaches_without_item_incident(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            vip = _vip(session, tracker)
            account = _account(session, tracker)
            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            incident = upsert_account_incident(session, account, vip, row)
            assert incident is not None
            tracker.incident_ids.append(incident.id)
            session.commit()

            item = _item(session, tracker, account, vip)
            _detection(session, item, "text_intent_llm", 0.75, label="harassment")
            session.commit()
            outcome = finalize_analysis(session, _analysis_context(item, vip))
            session.flush()
            assert outcome.incident_id == incident.id
            assert outcome.created is False
            item_incidents = list(session.execute(select(Incident).where(Incident.item_id == item.id)).scalars())
            assert item_incidents == []
            attached = session.get(IncidentItem, (incident.id, item.id))
            assert attached is not None
            assert attached.item_risk == pytest.approx(0.624, abs=0.002)

            solicitation_item = _item(session, tracker, account, vip, text_value="pay fake@okhdfcbank")
            _detection(session, solicitation_item, "solicitation", 1.0, label="upi")
            session.commit()
            outcome = finalize_analysis(session, _analysis_context(solicitation_item, vip))
            session.flush()
            assert outcome.severity == "critical"
            assert incident.severity is Severity.CRITICAL
            assert incident.risk_score == 1.0
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)


@DB_REQUIRED
def test_item_before_flag_merges_and_stays_frozen_on_rescore(pg_engine) -> None:
    tracker = _Tracker()
    try:
        with Session(pg_engine) as session:
            from aegis.pipeline.incidents import detector_scores, load_scoring_config, upsert_item_incident
            from aegis.pipeline.scoring import score_item

            vip = _vip(session, tracker)
            account = _account(session, tracker)
            item = _item(session, tracker, account, vip)
            _detection(session, item, "text_intent_llm", 0.75, label="harassment")
            session.commit()
            outcome = finalize_analysis(session, _analysis_context(item, vip))
            session.commit()
            assert outcome.created is True
            assert outcome.incident_id is not None
            tracker.incident_ids.append(outcome.incident_id)
            item_incident = session.get(Incident, outcome.incident_id)
            assert item_incident is not None
            frozen_risk = item_incident.risk_score
            frozen_severity = item_incident.severity

            row = _score_row(session, account, vip, score=0.80)
            session.commit()
            account_incident = upsert_account_incident(session, account, vip, row)
            assert account_incident is not None
            tracker.incident_ids.append(account_incident.id)
            session.flush()
            assert item_incident.merged_into_id == account_incident.id
            attached_rows = list(session.execute(select(IncidentItem).where(IncidentItem.item_id == item.id)).scalars())
            assert len(attached_rows) == 1

            _detection(session, item, "text_toxicity", 0.90)
            session.commit()
            finalize_analysis(session, _analysis_context(item, vip), trigger="media_analyzed")
            session.flush()
            assert item_incident.risk_score == frozen_risk
            assert item_incident.severity is frozen_severity
            attached = session.get(IncidentItem, (account_incident.id, item.id))
            assert attached is not None
            assert attached.item_risk is not None
            assert attached.item_risk > 0.75

            config = load_scoring_config(session)
            scores = detector_scores(session, item.id)
            result = score_item(
                config,
                scores,
                [VipLink(vip_id=vip.id, sensitivity="normal", match_confidence=1.0, name=vip.name)],
                followers=1000,
                engagement_total=0,
            )
            build = upsert_item_incident(session, item, result, config, detections=scores, trigger="media_analyzed")
            session.flush()
            assert build.incident is not None
            assert build.incident.id == account_incident.id
            assert item_incident.risk_score == frozen_risk
            assert item_incident.severity is frozen_severity
            session.rollback()
    finally:
        _cleanup(pg_engine, tracker)
