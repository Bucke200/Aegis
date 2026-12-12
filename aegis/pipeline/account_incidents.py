"""Account-incident building, attached-item scoring, merging, and suppression.

The builder runs inside the caller's impersonation finalize transaction:
the conditional claim UPDATE in ``impersonation.finalize_row`` owns the
transition, so the detection, the account incident, its ``incident_vips``
row, backfilled attachments, events, outbox rows, and capture requests
commit atomically (a builder failure rolls the score row back to pending
or stale). An item's ``item_risk`` on an account incident is always
recomputed per VIP from the stored detections with ``score_vip``; the
item incident's ``risk_score`` is a max over VIPs and is never reused.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.events import (
    CaptureRequest,
    CaptureTrigger,
    IncidentChange,
    build_capture_request,
    build_incident_event,
)
from aegis.common.logging import get_logger
from aegis.common.models.collected import Account, AccountVipScore, Item, ItemVip
from aegis.common.models.enums import (
    IncidentEventType,
    IncidentOutcome,
    IncidentStatus,
    IncidentSubject,
    Severity,
    SuppressionScope,
)
from aegis.common.models.incidents import Detection, Incident, IncidentEvent, IncidentItem, IncidentNote, IncidentVip
from aegis.common.models.ops import SUPPRESSION_EXPIRY_DAYS as SUPPRESSION_EXPIRY_DAYS
from aegis.common.models.ops import SuppressionRule
from aegis.common.models.reference import VIP
from aegis.common.outbox import (
    EVIDENCE_CAPTURE_REQUESTED,
    INCIDENT_CREATED,
    INCIDENT_MERGED,
    INCIDENT_UPDATED,
    enqueue,
)
from aegis.pipeline.incidents import detector_scores, load_scoring_config
from aegis.pipeline.scoring import (
    DEFAULT_BANDS,
    DetectorScore,
    ScoringConfig,
    VipLink,
    critical_override,
    is_threat_class,
    reach_multiplier,
    score_vip,
    severity_for,
    severity_rank,
    vip_multiplier,
)

log = get_logger(__name__)

BACKFILL_WINDOW_DAYS = 30


@dataclass(frozen=True)
class _AccountScore:
    risk: float
    severity: str
    override: str | None
    imp_risk: float
    s_imp: float
    worst_item_id: uuid.UUID | None
    worst_item_risk: float
    threat_types: list[str]


def find_open_account_incident(session: Session, account_id: uuid.UUID, vip_id: uuid.UUID) -> Incident | None:
    """Return the one live account incident for (account, VIP), if any."""

    return session.execute(
        select(Incident).where(
            Incident.subject_type == IncidentSubject.ACCOUNT,
            Incident.account_id == account_id,
            Incident.subject_vip_id == vip_id,
            Incident.status.not_in([IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE]),
        )
    ).scalar_one_or_none()


def _engagement_total(item: Item) -> int:
    return sum(value for value in (item.engagement or {}).values() if isinstance(value, int))


def item_incident_for(session: Session, item_id: uuid.UUID) -> Incident | None:
    return session.execute(
        select(Incident).where(Incident.subject_type == IncidentSubject.ITEM, Incident.item_id == item_id)
    ).scalar_one_or_none()


def compute_item_risk_vip(session: Session, item: Item, vip: VIP, config: ScoringConfig) -> float:
    """Recompute one item's risk for one VIP from its stored detections."""

    link_row = session.get(ItemVip, (item.id, vip.id))
    match_confidence = link_row.match_confidence if link_row is not None else 1.0
    account = session.get(Account, item.account_id) if item.account_id is not None else None
    followers = account.followers if account is not None and account.followers else 0
    detections = detector_scores(session, item.id)
    threat_class = is_threat_class(detections) or any(
        detection.detector == "solicitation" and detection.score > 0 for detection in detections
    )
    result = score_vip(
        config,
        VipLink(
            vip_id=vip.id,
            sensitivity=vip.sensitivity.value,
            match_confidence=match_confidence,
            name=vip.name,
        ),
        detections,
        followers=followers,
        engagement_total=_engagement_total(item),
        threat_class=threat_class,
    )
    return result.risk


def merged_item_risk(session: Session, item_incident: Incident, item: Item, vip: VIP, config: ScoringConfig) -> float:
    """The item_risk a merged item contributes, per the design merge table."""

    if item_incident.status is IncidentStatus.FALSE_POSITIVE:
        return 0.0
    if item_incident.severity_manual and item_incident.status in (
        IncidentStatus.NEW,
        IncidentStatus.UNDER_REVIEW,
        IncidentStatus.ESCALATED,
    ):
        return float(
            config.bands.get(item_incident.severity.value, DEFAULT_BANDS.get(item_incident.severity.value, 0.30))
        )
    return compute_item_risk_vip(session, item, vip, config)


def _attached_rows(session: Session, incident_id: uuid.UUID) -> list[IncidentItem]:
    return list(
        session.execute(
            select(IncidentItem).where(IncidentItem.incident_id == incident_id).order_by(IncidentItem.attached_at)
        ).scalars()
    )


def _override_for_attached(session: Session, incident: Incident) -> str | None:
    rows = _attached_rows(session, incident.id)
    if not rows:
        return None
    false_positive_items = set(
        session.execute(
            select(Incident.item_id).where(
                Incident.subject_type == IncidentSubject.ITEM,
                Incident.status == IncidentStatus.FALSE_POSITIVE,
            )
        ).scalars()
    )
    candidate_ids = [row.item_id for row in rows if row.item_id not in false_positive_items]
    if not candidate_ids:
        return None
    detections = list(session.execute(select(Detection).where(Detection.item_id.in_(candidate_ids))).scalars())
    if any(row.detector == "solicitation" and row.score > 0 for row in detections):
        return "solicitation"
    return critical_override(
        [
            DetectorScore(
                detector=row.detector,
                score=row.score,
                label=row.label,
                details=row.details or {},
                vip_id=row.vip_id,
            )
            for row in detections
        ]
    )


def _threat_types_for(session: Session, incident: Incident) -> list[str]:
    rows = _attached_rows(session, incident.id)
    types: set[str] = {"impersonation"}
    if not rows:
        return sorted(types)
    detections = list(
        session.execute(select(Detection).where(Detection.item_id.in_([row.item_id for row in rows]))).scalars()
    )
    for detection in detections:
        if detection.detector == "text_intent_llm" and detection.label not in (None, "none", "criticism"):
            types.add(str(detection.label))
        elif detection.detector in ("leak_pattern", "leak_fingerprint_match"):
            types.add("leak")
        elif detection.detector == "repurposed_media":
            types.add("repurposed_media")
        elif detection.detector == "campaign_member":
            types.add("campaign")
        elif detection.detector == "solicitation" and detection.score > 0:
            types.add("solicitation")
    return sorted(types)


def _compute_account_score(
    session: Session,
    incident: Incident,
    account: Account,
    vip: VIP,
    s_imp: float | None,
    config: ScoringConfig,
) -> _AccountScore:
    score_imp = min(max(s_imp or 0.0, 0.0), 1.0)
    imp_risk = min(
        1.0,
        config.weight_for("impersonation")
        * score_imp
        * reach_multiplier(account.followers or 0, 0)
        * vip_multiplier(vip.sensitivity.value),
    )
    rows = _attached_rows(session, incident.id)
    risks = [(row.item_id, float(row.item_risk)) for row in rows if row.item_risk is not None]
    worst_item_id, worst_risk = max(risks, key=lambda pair: pair[1]) if risks else (None, 0.0)
    override: str | None = None
    if s_imp is not None and s_imp > vip.impersonation_threshold:
        override = _override_for_attached(session, incident)
    risk = 1.0 - (1.0 - imp_risk) * (1.0 - worst_risk)
    if override is not None:
        risk = 1.0
    risk = round(min(risk, 1.0), 4)
    severity = "critical" if override is not None else severity_for(risk, config.bands)
    return _AccountScore(
        risk=risk,
        severity=severity,
        override=override,
        imp_risk=round(imp_risk, 4),
        s_imp=score_imp,
        worst_item_id=worst_item_id,
        worst_item_risk=worst_risk,
        threat_types=_threat_types_for(session, incident),
    )


def _explanation(account: Account, vip: VIP, computed: _AccountScore) -> str:
    handle = account.handle or account.platform_account_id
    suspect = handle if handle.startswith("@") else f"@{handle}"
    worst = str(computed.worst_item_id) if computed.worst_item_id is not None else "none"
    text = (
        f"Impersonation risk {computed.risk:.2f} ({computed.severity}); "
        f"suspect {suspect} score {computed.s_imp:.2f}; VIP: {vip.name}; "
        f"worst attached item {worst} (item_risk {computed.worst_item_risk:.2f})"
    )
    if computed.override is not None:
        text += f"; override: {computed.override}"
    return text + "."


def _apply_score(
    incident: Incident, account: Account, vip: VIP, computed: _AccountScore, config: ScoringConfig
) -> None:
    incident.risk_score = computed.risk
    if not incident.severity_manual:
        incident.severity = Severity(computed.severity)
    incident.threat_types = computed.threat_types
    incident.explanation = _explanation(account, vip, computed)
    incident.scoring_config_version = config.version


def _score_row_for(session: Session, account_id: uuid.UUID, vip_id: uuid.UUID) -> AccountVipScore | None:
    return session.get(AccountVipScore, (account_id, vip_id))


def rescore_account_incident(
    session: Session,
    incident: Incident,
    *,
    config: ScoringConfig | None = None,
    trigger: str | None = None,
    capture_on_crossing: bool = True,
) -> Incident:
    """Recompute an account incident's score from stored values and record it."""

    resolved_config = config if config is not None else load_scoring_config(session)
    if incident.account_id is None or incident.subject_vip_id is None:
        return incident
    account = session.get(Account, incident.account_id)
    vip = session.get(VIP, incident.subject_vip_id)
    if account is None or vip is None:
        return incident
    row = _score_row_for(session, account.id, vip.id)
    s_imp = row.score if row is not None else None
    if s_imp is not None and s_imp > vip.impersonation_threshold:
        incident.below_threshold = False
    old_score = incident.risk_score
    old_severity = incident.severity
    computed = _compute_account_score(session, incident, account, vip, s_imp, resolved_config)
    _apply_score(incident, account, vip, computed, resolved_config)
    session.add(
        IncidentEvent(
            incident_id=incident.id,
            event_type=IncidentEventType.RESCORE,
            from_value={"risk_score": old_score, "severity": old_severity.value},
            to_value={"risk_score": incident.risk_score, "severity": incident.severity.value},
            reason=trigger,
        )
    )
    session.flush()
    event = build_incident_event(session, incident, IncidentChange.RESCORED, previous_severity=old_severity)
    enqueue(session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))
    capture_rank = severity_rank(resolved_config.capture_severity)
    if capture_on_crossing and severity_rank(old_severity.value) < capture_rank <= severity_rank(
        incident.severity.value
    ):
        capture = build_capture_request(session, incident, CaptureTrigger.RESCORED)
        enqueue(session, EVIDENCE_CAPTURE_REQUESTED, capture.model_dump(mode="json", by_alias=True))
    return incident


def merge_item_incident(
    session: Session,
    item_incident: Incident,
    account_incident: Incident,
    vip: VIP,
    config: ScoringConfig,
) -> float:
    """Merge one item incident into an account incident per the design table."""

    item = session.get(Item, item_incident.item_id) if item_incident.item_id is not None else None
    if item is None:
        return 0.0
    risk = merged_item_risk(session, item_incident, item, vip, config)
    item_incident.merged_into_id = account_incident.id
    session.flush()
    session.add(
        IncidentEvent(
            incident_id=item_incident.id,
            event_type=IncidentEventType.MERGED_INTO,
            to_value={"merged_into_id": str(account_incident.id), "item_id": str(item.id), "item_risk": risk},
        )
    )
    if account_incident.assignee_id is None and item_incident.assignee_id is not None:
        account_incident.assignee_id = item_incident.assignee_id
        session.add(
            IncidentEvent(
                incident_id=account_incident.id,
                event_type=IncidentEventType.ASSIGN,
                from_value={"assignee_id": None},
                to_value={"assignee_id": str(item_incident.assignee_id)},
            )
        )
    if account_incident.campaign_id is None and item_incident.campaign_id is not None:
        account_incident.campaign_id = item_incident.campaign_id
        session.add(
            IncidentEvent(
                incident_id=account_incident.id,
                event_type=IncidentEventType.CAMPAIGN_LINKED,
                to_value={"campaign_id": str(item_incident.campaign_id), "item_id": str(item.id)},
            )
        )
    session.flush()
    merged_event = build_incident_event(session, item_incident, IncidentChange.MERGED)
    enqueue(session, INCIDENT_MERGED, merged_event.model_dump(mode="json", by_alias=True))
    return risk


def attach_item(
    session: Session,
    incident: Incident,
    item: Item,
    vip: VIP,
    *,
    config: ScoringConfig | None = None,
    trigger: str = "item_attached",
    rescore: bool = True,
    capture: bool = True,
    capture_on_crossing: bool = False,
) -> float:
    """Attach one item to an account incident and return its item_risk."""

    resolved_config = config if config is not None else load_scoring_config(session)
    existing_row = session.get(IncidentItem, (incident.id, item.id))
    item_incident = item_incident_for(session, item.id)
    if existing_row is not None:
        if item_incident is not None and (
            item_incident.status is IncidentStatus.FALSE_POSITIVE or item_incident.merged_into_id == incident.id
        ):
            risk = merged_item_risk(session, item_incident, item, vip, resolved_config)
        else:
            risk = compute_item_risk_vip(session, item, vip, resolved_config)
        existing_row.item_risk = risk
        session.flush()
        if rescore:
            rescore_account_incident(
                session,
                incident,
                config=resolved_config,
                trigger=trigger,
                capture_on_crossing=capture_on_crossing,
            )
        return risk

    if item_incident is not None and item_incident.merged_into_id is None:
        risk = merge_item_incident(session, item_incident, incident, vip, resolved_config)
    elif item_incident is not None and (
        item_incident.status is IncidentStatus.FALSE_POSITIVE or item_incident.merged_into_id == incident.id
    ):
        risk = merged_item_risk(session, item_incident, item, vip, resolved_config)
    else:
        risk = compute_item_risk_vip(session, item, vip, resolved_config)

    session.add(IncidentItem(incident_id=incident.id, item_id=item.id, item_risk=risk))
    session.flush()
    session.add(
        IncidentEvent(
            incident_id=incident.id,
            event_type=IncidentEventType.ITEM_ATTACHED,
            to_value={
                "item_id": str(item.id),
                "item_risk": risk,
                "item_incident_id": str(item_incident.id) if item_incident is not None else None,
            },
        )
    )
    session.flush()
    if capture:
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ACCOUNT,
            item_id=item.id,
            account_id=incident.account_id,
            trigger=CaptureTrigger.ITEM_ATTACHED,
        )
        enqueue(session, EVIDENCE_CAPTURE_REQUESTED, request.model_dump(mode="json", by_alias=True))
    if rescore:
        rescore_account_incident(
            session,
            incident,
            config=resolved_config,
            trigger=trigger,
            capture_on_crossing=capture_on_crossing,
        )
    return risk


def find_account_suppression(
    session: Session,
    account_id: uuid.UUID,
    vip_id: uuid.UUID,
    profile_hash: str | None,
    *,
    now: datetime | None = None,
) -> SuppressionRule | None:
    """Return an active impersonation suppression rule for this exact profile.

    A profile with no hash matches a rule stored with no hash: both are the
    unchanged legacy profile, so ``None`` on both sides is a match, while a
    hash on only one side is a changed profile and does not match.
    """

    resolved_now = now if now is not None else datetime.now(UTC)
    rules = session.execute(
        select(SuppressionRule).where(
            SuppressionRule.scope == SuppressionScope.ACCOUNT,
            or_(SuppressionRule.expires_at.is_(None), SuppressionRule.expires_at > resolved_now),
        )
    ).scalars()
    for rule in rules:
        match: dict[str, Any] = rule.match or {}
        if (
            str(match.get("account_id")) == str(account_id)
            and str(match.get("vip_id")) == str(vip_id)
            and match.get("profile_hash") == profile_hash
        ):
            return rule
    return None


def _latest_resolved_account_incident(session: Session, account_id: uuid.UUID, vip_id: uuid.UUID) -> Incident | None:
    return session.execute(
        select(Incident)
        .where(
            Incident.subject_type == IncidentSubject.ACCOUNT,
            Incident.account_id == account_id,
            Incident.subject_vip_id == vip_id,
            Incident.status == IncidentStatus.RESOLVED,
        )
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .limit(1)
    ).scalar_one_or_none()


def upsert_account_incident(
    session: Session,
    account: Account,
    vip: VIP,
    row: AccountVipScore,
    *,
    detection: Detection | None = None,
    config: ScoringConfig | None = None,
    trigger: str = "impersonation_score",
    now: datetime | None = None,
) -> Incident | None:
    """Create or rescore the one open account incident for (account, VIP)."""

    resolved_config = config if config is not None else load_scoring_config(session)
    resolved_now = now if now is not None else datetime.now(UTC)
    existing = find_open_account_incident(session, account.id, vip.id)
    if existing is not None:
        return rescore_account_incident(session, existing, config=resolved_config, trigger=trigger)
    if find_account_suppression(session, account.id, vip.id, account.profile_hash, now=resolved_now) is not None:
        if detection is not None:
            detection.details = {**(detection.details or {}), "suppressed": True}
            session.flush()
        log.info("account_incident_suppressed", account_id=str(account.id), vip_id=str(vip.id))
        return None

    predecessor = _latest_resolved_account_incident(session, account.id, vip.id)
    incident = Incident(
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account.id,
        subject_vip_id=vip.id,
        predecessor_id=predecessor.id if predecessor is not None else None,
        source=account.source,
        language=None,
        risk_score=0.0,
        severity=Severity.LOW,
        threat_types=["impersonation"],
        scoring_config_version=resolved_config.version,
    )
    try:
        with session.begin_nested():
            session.add(incident)
            session.flush()
    except IntegrityError:
        raced = find_open_account_incident(session, account.id, vip.id)
        if raced is None:
            raise
        return rescore_account_incident(session, raced, config=resolved_config, trigger=trigger)

    session.add(IncidentVip(incident_id=incident.id, vip_id=vip.id))
    session.flush()

    cutoff = resolved_now - timedelta(days=BACKFILL_WINDOW_DAYS)
    backfill_items = list(
        session.execute(
            select(Item)
            .join(ItemVip, ItemVip.item_id == Item.id)
            .where(
                Item.account_id == account.id,
                ItemVip.vip_id == vip.id,
                Item.collected_at >= cutoff,
            )
            .order_by(Item.collected_at, Item.id)
        ).scalars()
    )
    for item in backfill_items:
        attach_item(
            session,
            incident,
            item,
            vip,
            config=resolved_config,
            trigger="item_attached",
            rescore=False,
            capture=False,
        )

    score_row = _score_row_for(session, account.id, vip.id) or row
    computed = _compute_account_score(
        session, incident, account, vip, score_row.score if score_row is not None else None, resolved_config
    )
    _apply_score(incident, account, vip, computed, resolved_config)
    if predecessor is not None:
        session.add(
            IncidentEvent(
                incident_id=incident.id,
                event_type=IncidentEventType.PREDECESSOR,
                to_value={"predecessor_id": str(predecessor.id)},
            )
        )
    session.flush()
    created_event = build_incident_event(session, incident, IncidentChange.CREATED)
    enqueue(session, INCIDENT_CREATED, created_event.model_dump(mode="json", by_alias=True))
    if severity_rank(incident.severity.value) >= severity_rank(resolved_config.capture_severity):
        capture = build_capture_request(session, incident, CaptureTrigger.CREATED)
        enqueue(session, EVIDENCE_CAPTURE_REQUESTED, capture.model_dump(mode="json", by_alias=True))
    return incident


def handle_below_threshold(
    session: Session,
    account: Account,
    vip: VIP,
    row: AccountVipScore,
    *,
    config: ScoringConfig | None = None,
) -> Incident | None:
    """Apply the raised-threshold rule to an open account incident.

    Only the threshold-only re-evaluation path calls this. An untouched,
    non-critical incident with no medium-or-above attached item is
    auto-resolved; anything else stays open behind ``below_threshold``.
    """

    incident = find_open_account_incident(session, account.id, vip.id)
    if incident is None or row.score is None or row.score > vip.impersonation_threshold:
        return incident
    resolved_config = config if config is not None else load_scoring_config(session)
    rows = _attached_rows(session, incident.id)
    worst_risk = max((float(item_row.item_risk) for item_row in rows if item_row.item_risk is not None), default=0.0)
    has_notes = (
        session.execute(select(IncidentNote.id).where(IncidentNote.incident_id == incident.id).limit(1)).first()
        is not None
    )
    reason = (
        f"impersonation score {row.score} at or below threshold "
        f"{vip.impersonation_threshold} (VIP config version {vip.config_version})"
    )
    untouched = (
        incident.status is IncidentStatus.NEW
        and incident.assignee_id is None
        and not has_notes
        and not incident.severity_manual
        and incident.severity is not Severity.CRITICAL
        and worst_risk < float(resolved_config.bands.get("medium", 0.55))
    )
    old_status = incident.status
    if untouched:
        incident.status = IncidentStatus.RESOLVED
        incident.outcome = IncidentOutcome.BELOW_THRESHOLD
        incident.below_threshold = True
        session.add(
            IncidentEvent(
                incident_id=incident.id,
                event_type=IncidentEventType.STATUS_CHANGE,
                from_value={"status": old_status.value},
                to_value={"status": IncidentStatus.RESOLVED.value, "outcome": IncidentOutcome.BELOW_THRESHOLD.value},
                reason=reason,
            )
        )
        session.flush()
        event = build_incident_event(session, incident, IncidentChange.STATUS)
        enqueue(session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))
    else:
        incident.below_threshold = True
        session.add(
            IncidentEvent(
                incident_id=incident.id,
                event_type=IncidentEventType.RESCORE,
                from_value={"risk_score": incident.risk_score, "severity": incident.severity.value},
                to_value={"risk_score": incident.risk_score, "severity": incident.severity.value},
                reason=reason,
            )
        )
        session.flush()
        event = build_incident_event(session, incident, IncidentChange.RESCORED, previous_severity=incident.severity)
        enqueue(session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))
    return incident
