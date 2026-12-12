"""Incident building, re-scoring, and suppression checks.

Events built here carry ``change=created`` on creation and
``change=rescored`` on every update, because the caller has just scored or
re-scored the item. A capture request is enqueued in the same transaction when
the incident first reaches the capture severity: on creation, and on a re-score
whose new severity is at or above the capture severity while the old one was
below it. An item incident merged into an account incident is frozen:
re-scores update its attached ``item_risk`` and rescore the account
incident instead of touching the merged incident.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from aegis.common.events import CaptureTrigger, IncidentChange, build_capture_request, build_incident_event
from aegis.common.models.collected import Item
from aegis.common.models.enums import IncidentEventType, IncidentStatus, IncidentSubject, Severity, SuppressionScope
from aegis.common.models.incidents import Incident, IncidentEvent, IncidentVip
from aegis.common.models.incidents import ScoringConfig as ScoringConfigRow
from aegis.common.models.ops import SuppressionRule
from aegis.common.models.reference import VIP
from aegis.common.outbox import EVIDENCE_CAPTURE_REQUESTED, INCIDENT_CREATED, INCIDENT_UPDATED, enqueue
from aegis.pipeline.scoring import (
    DEFAULT_BANDS,
    INCIDENT_THRESHOLD,
    DetectorScore,
    ScoringConfig,
    ScoringResult,
    incident_vip_ids,
    severity_rank,
    threat_types_for,
)


@dataclass(frozen=True)
class IncidentBuild:
    incident: Incident | None
    created: bool
    capture_required: bool
    rescored: bool = False


def load_scoring_config(session: Session) -> ScoringConfig:
    """Load the newest scoring configuration, falling back to the v1 defaults."""

    row = session.execute(
        select(ScoringConfigRow).order_by(ScoringConfigRow.version.desc()).limit(1)
    ).scalar_one_or_none()
    if row is None:
        return ScoringConfig()
    overrides: dict[str, Any] = row.overrides or {}
    return ScoringConfig(
        version=row.version,
        weights=dict(row.weights or {}),
        bands=dict(row.bands or DEFAULT_BANDS),
        capture_severity=str(overrides.get("capture_severity", "medium")),
    )


def is_suppressed(
    session: Session,
    *,
    text: str | None,
    account_id: uuid.UUID | None,
) -> bool:
    """Check active suppression rules before creating an incident."""

    rules = session.execute(
        select(SuppressionRule).where(
            or_(
                SuppressionRule.expires_at.is_(None),
                SuppressionRule.expires_at > func.now(),
            )
        )
    ).scalars()
    haystack = (text or "").lower()
    for rule in rules:
        match = rule.match or {}
        if rule.scope is SuppressionScope.ACCOUNT and "profile_hash" in match:
            continue
        if match.get("account_id") and account_id is not None and str(match["account_id"]) == str(account_id):
            return True
        keyword = match.get("keyword")
        if keyword and str(keyword).lower() in haystack:
            return True
        domain = match.get("domain")
        if domain and str(domain).lower() in haystack:
            return True
    return False


def _sync_incident_vips(session: Session, incident: Incident, vip_ids: list[uuid.UUID]) -> None:
    existing = {
        row.vip_id
        for row in session.execute(select(IncidentVip).where(IncidentVip.incident_id == incident.id)).scalars()
    }
    for vip_id in vip_ids:
        if vip_id not in existing:
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))


def upsert_item_incident(
    session: Session,
    item: Item,
    result: ScoringResult,
    config: ScoringConfig,
    *,
    detections: list[DetectorScore],
    trigger: str | None = None,
) -> IncidentBuild:
    """Create or update the item's incident; idempotent per item."""

    existing = session.execute(
        select(Incident).where(Incident.subject_type == IncidentSubject.ITEM).where(Incident.item_id == item.id)
    ).scalar_one_or_none()

    if existing is not None and existing.merged_into_id is not None:
        from aegis.pipeline.account_incidents import attach_item

        account_incident = session.get(Incident, existing.merged_into_id)
        if account_incident is None or account_incident.subject_vip_id is None:
            return IncidentBuild(existing, False, False)
        if account_incident.status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE):
            return IncidentBuild(existing, False, False)
        vip = session.get(VIP, account_incident.subject_vip_id)
        if vip is None:
            return IncidentBuild(existing, False, False)
        attach_item(
            session,
            account_incident,
            item,
            vip,
            config=config,
            trigger=trigger or "merged_item_rescore",
            capture_on_crossing=True,
        )
        return IncidentBuild(account_incident, False, result.capture_required, rescored=True)

    vip_ids = incident_vip_ids(result)
    if result.item_risk < INCIDENT_THRESHOLD or not vip_ids:
        return IncidentBuild(existing, False, False)
    if is_suppressed(session, text=item.text, account_id=item.account_id):
        return IncidentBuild(existing, False, False)

    threat_types = threat_types_for(result, detections)

    if existing is None:
        incident = Incident(
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            source=item.source,
            language=item.language,
            risk_score=result.item_risk,
            severity=Severity(result.severity),
            threat_types=threat_types,
            explanation=result.explanation,
            scoring_config_version=config.version,
        )
        session.add(incident)
        session.flush()
        for vip_id in vip_ids:
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
        session.flush()
        created_event = build_incident_event(session, incident, IncidentChange.CREATED)
        enqueue(session, INCIDENT_CREATED, created_event.model_dump(mode="json", by_alias=True))
        if result.capture_required:
            capture = build_capture_request(session, incident, CaptureTrigger.CREATED)
            enqueue(session, EVIDENCE_CAPTURE_REQUESTED, capture.model_dump(mode="json", by_alias=True))
        return IncidentBuild(incident, True, result.capture_required)

    old_score = existing.risk_score
    old_severity = existing.severity
    existing.risk_score = result.item_risk
    if not existing.severity_manual:
        existing.severity = Severity(result.severity)
    existing.explanation = result.explanation
    existing.threat_types = threat_types
    existing.scoring_config_version = config.version
    _sync_incident_vips(session, existing, vip_ids)

    rescored = trigger is not None
    if rescored:
        session.add(
            IncidentEvent(
                incident_id=existing.id,
                event_type=IncidentEventType.RESCORE,
                from_value={"risk_score": old_score, "severity": old_severity.value},
                to_value={
                    "risk_score": existing.risk_score,
                    "severity": existing.severity.value,
                },
                reason=trigger,
            )
        )
    updated_event = build_incident_event(
        session,
        existing,
        IncidentChange.RESCORED,
        previous_severity=old_severity,
    )
    enqueue(session, INCIDENT_UPDATED, updated_event.model_dump(mode="json", by_alias=True))

    capture_rank = severity_rank(config.capture_severity)
    if severity_rank(old_severity) < capture_rank <= severity_rank(existing.severity):
        capture = build_capture_request(session, existing, CaptureTrigger.RESCORED)
        enqueue(session, EVIDENCE_CAPTURE_REQUESTED, capture.model_dump(mode="json", by_alias=True))

    return IncidentBuild(existing, False, result.capture_required, rescored=rescored)


def detector_scores(session: Session, item_id: uuid.UUID) -> list[DetectorScore]:
    """Load the item's persisted detections as scorer inputs."""

    from aegis.common.models.incidents import Detection

    rows = session.execute(select(Detection).where(Detection.item_id == item_id)).scalars()
    return [
        DetectorScore(
            detector=row.detector,
            score=row.score,
            label=row.label,
            details=row.details or {},
            vip_id=row.vip_id,
        )
        for row in rows
    ]
