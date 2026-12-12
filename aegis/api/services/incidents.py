"""Incident queries, workflow transitions, notes, assignment, and bulk actions."""

from __future__ import annotations

import base64
import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, literal, or_, select, tuple_
from sqlalchemy.orm import Session

from aegis.api.dependencies import can_reveal_sensitive, scoped_vip_ids
from aegis.common.audit import record
from aegis.common.encryption import EncryptionKeyService, entry_aad, get_encryption_service
from aegis.common.events import IncidentChange, build_incident_event
from aegis.common.logging import get_logger
from aegis.common.masking import mask_text, redact_vip_names, scoped_vip_names
from aegis.common.models.collected import Account, AccountVipScore, Item
from aegis.common.models.enums import (
    IncidentEventType,
    IncidentOutcome,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
    LabelKind,
    ScoreState,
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
from aegis.common.models.ops import SUPPRESSION_EXPIRY_DAYS, EvidenceArtifact, Label, SuppressionRule, User
from aegis.common.outbox import INCIDENT_UPDATED, enqueue

SEVERITY_RANKS = {"low": 0, "medium": 1, "high": 2, "critical": 3}
ALLOWED_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.NEW: {IncidentStatus.UNDER_REVIEW},
    IncidentStatus.UNDER_REVIEW: {
        IncidentStatus.ESCALATED,
        IncidentStatus.RESOLVED,
        IncidentStatus.FALSE_POSITIVE,
    },
    IncidentStatus.ESCALATED: {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.RESOLVED: {IncidentStatus.UNDER_REVIEW},
    IncidentStatus.FALSE_POSITIVE: {IncidentStatus.UNDER_REVIEW},
}
REOPEN_FROM = {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
EDIT_ROLES = {UserRole.ANALYST, UserRole.LEAD, UserRole.ADMIN}
REOPEN_ROLES = {UserRole.LEAD, UserRole.ADMIN}
LEAK_DETECTORS = ("leak_pattern", "leak_fingerprint_match")

_log = get_logger("aegis.incidents")


class IncidentNotFoundError(LookupError):
    """Raised when an incident is missing or outside the user's scope."""


class InvalidTransitionError(ValueError):
    """Raised when a status transition is not allowed for the caller."""


class OutcomeRequiredError(ValueError):
    """Raised when resolving an incident without an analyst outcome."""


class MergeReadOnlyError(ValueError):
    """Raised when changing a merged (read-only) incident."""


class RevealNotFoundError(LookupError):
    """Raised when a detection or finding is missing or not attached."""


class RevealForbiddenError(PermissionError):
    """Raised when the caller holds no reveal grant for the detection."""


class RevealIntegrityError(ValueError):
    """Raised when an encrypted finding cannot be decrypted."""


@dataclass
class IncidentFilters:
    severity: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    source: list[str] = field(default_factory=list)
    language: list[str] = field(default_factory=list)
    vip_ids: list[uuid.UUID] = field(default_factory=list)
    assignee_ids: list[uuid.UUID] = field(default_factory=list)
    campaign_id: uuid.UUID | None = None
    threat_types: list[str] = field(default_factory=list)
    created_from: datetime | None = None
    created_to: datetime | None = None
    include_merged: bool = False


@dataclass(frozen=True)
class IncidentView:
    """An incident as one caller may see it.

    The VIP ids are the caller's own VIPs only, and the explanation has the
    names of the other VIPs redacted, so a scoped reader never learns about a
    VIP outside their scope.
    """

    incident: Incident
    explanation: str | None
    vip_ids: list[uuid.UUID]
    leak_item_masked: bool = False

    def __getattr__(self, name: str) -> Any:
        if name == "incident":
            raise AttributeError(name)
        return getattr(self.incident, name)


@dataclass(frozen=True)
class AttachedItemView:
    """One item attached to an account incident, with its stored item_risk."""

    item: Item | None
    item_risk: float | None
    attached_at: datetime
    merged_into_id: uuid.UUID | None
    item_incident_id: uuid.UUID | None


@dataclass(frozen=True)
class DetectionView:
    """A detection as one caller may see it, encrypted values stripped."""

    id: uuid.UUID
    detector: str
    model_version: str
    input_variant: InputVariant
    score: float
    label: str | None
    spans: list[Any]
    details: dict[str, Any]
    revealable: list[bool]
    created_at: datetime


@dataclass(frozen=True)
class RevealResult:
    """One revealed sensitive value with its masked preview."""

    value: str
    masked: str
    category: str


def _sanitize_details(details: Any, visible_vip_ids: set[uuid.UUID] | None = None) -> dict[str, Any]:
    """Deep-copy detection details with encrypted envelopes removed.

    ``visible_vip_ids=None`` keeps every matched ``vip_id`` (admin); a scoped
    set drops the key from matched entries outside the caller's visible VIPs.
    """

    if not isinstance(details, dict):
        return {}
    copied = copy.deepcopy(details)

    def strip(value: Any) -> None:
        if isinstance(value, dict):
            value.pop("enc", None)
            for nested in value.values():
                strip(nested)
        elif isinstance(value, list):
            for nested in value:
                strip(nested)

    strip(copied)
    if visible_vip_ids is not None:
        matched = copied.get("matched")
        if isinstance(matched, list):
            for entry in matched:
                if isinstance(entry, dict) and "vip_id" in entry:
                    _present, entry_vip = _entry_vip_id(entry)
                    if entry_vip is None or entry_vip not in visible_vip_ids:
                        entry.pop("vip_id", None)
    return copied


def _entry_vip_id(entry: Any) -> tuple[bool, uuid.UUID | None]:
    if not isinstance(entry, dict) or "vip_id" not in entry:
        return False, None
    raw = entry["vip_id"]
    if isinstance(raw, uuid.UUID):
        return True, raw
    if isinstance(raw, str):
        try:
            return True, uuid.UUID(raw)
        except ValueError:
            return True, None
    return True, None


def _masked_item(item: Item) -> Item:
    values: dict[str, Any] = {column.name: getattr(item, column.name) for column in Item.__table__.columns}
    if isinstance(values.get("text"), str):
        values["text"] = mask_text(values["text"])
    if isinstance(values.get("ocr_text"), str):
        values["ocr_text"] = mask_text(values["ocr_text"])
    return Item(**values)


def _reveal_entries(details: Any) -> list[Any]:
    if not isinstance(details, dict):
        return []
    findings = details.get("findings")
    if isinstance(findings, list):
        return findings
    matched = details.get("matched")
    if isinstance(matched, list):
        return matched
    return []


class IncidentService:
    """Read and workflow operations over incidents, scoped to the caller."""

    def __init__(self, session: Session, encryption: EncryptionKeyService | None = None) -> None:
        self.session = session
        self.encryption = encryption

    def _scope_condition(self, scopes: set[uuid.UUID] | None) -> Any:
        if scopes is None:
            return None
        return Incident.id.in_(select(IncidentVip.incident_id).where(IncidentVip.vip_id.in_(scopes)))

    def _apply_filters(self, stmt: Any, filters: IncidentFilters) -> Any:
        if not filters.include_merged:
            stmt = stmt.where(Incident.merged_into_id.is_(None))
        if filters.severity:
            stmt = stmt.where(Incident.severity.in_(filters.severity))
        if filters.status:
            stmt = stmt.where(Incident.status.in_(filters.status))
        if filters.source:
            stmt = stmt.where(Incident.source.in_(filters.source))
        if filters.language:
            plain = [value for value in filters.language if value != "none"]
            conditions = []
            if plain:
                conditions.append(Incident.language.in_(plain))
            if "none" in filters.language:
                conditions.append(Incident.language.is_(None))
            stmt = stmt.where(or_(*conditions))
        if filters.assignee_ids:
            stmt = stmt.where(Incident.assignee_id.in_(filters.assignee_ids))
        if filters.campaign_id is not None:
            stmt = stmt.where(Incident.campaign_id == filters.campaign_id)
        if filters.threat_types:
            stmt = stmt.where(Incident.threat_types.overlap(filters.threat_types))
        if filters.vip_ids:
            stmt = stmt.where(
                Incident.id.in_(select(IncidentVip.incident_id).where(IncidentVip.vip_id.in_(filters.vip_ids)))
            )
        if filters.created_from is not None:
            stmt = stmt.where(Incident.created_at >= filters.created_from)
        if filters.created_to is not None:
            stmt = stmt.where(Incident.created_at <= filters.created_to)
        return stmt

    def _enrich(self, incidents: list[Incident], scopes: set[uuid.UUID] | None) -> list[IncidentView]:
        """Attach VIP ids, item, account, and assignee for the API response.

        The names of the VIPs the caller may not see are collected once for
        the whole batch, so a list of fifty incidents does not scan the VIP
        table fifty times.
        """

        if not incidents:
            return []
        incident_ids = [incident.id for incident in incidents]
        vip_map: dict[uuid.UUID, list[uuid.UUID]] = {incident_id: [] for incident_id in incident_ids}
        for incident_id, vip_id in self.session.execute(
            select(IncidentVip.incident_id, IncidentVip.vip_id).where(IncidentVip.incident_id.in_(incident_ids))
        ):
            vip_map[incident_id].append(vip_id)
        hidden_names, visible_names = scoped_vip_names(self.session, scopes)

        item_ids = {incident.item_id for incident in incidents if incident.item_id is not None}
        items = (
            {row.id: row for row in self.session.execute(select(Item).where(Item.id.in_(item_ids))).scalars()}
            if item_ids
            else {}
        )
        leak_item_ids: set[uuid.UUID] = set()
        if item_ids:
            leak_item_ids = {
                item_id
                for item_id in self.session.execute(
                    select(Detection.item_id).where(
                        Detection.item_id.in_(item_ids),
                        Detection.detector.in_(LEAK_DETECTORS),
                    )
                ).scalars()
                if item_id is not None
            }
        account_ids = {incident.account_id for incident in incidents if incident.account_id is not None}
        for incident in incidents:
            item = items.get(incident.item_id) if incident.item_id is not None else None
            if item is not None and item.account_id is not None:
                account_ids.add(item.account_id)
        accounts = (
            {row.id: row for row in self.session.execute(select(Account).where(Account.id.in_(account_ids))).scalars()}
            if account_ids
            else {}
        )
        assignee_ids = {incident.assignee_id for incident in incidents if incident.assignee_id is not None}
        assignees = (
            {row.id: row for row in self.session.execute(select(User).where(User.id.in_(assignee_ids))).scalars()}
            if assignee_ids
            else {}
        )

        views: list[IncidentView] = []
        for incident in incidents:
            item = items.get(incident.item_id) if incident.item_id is not None else None
            account = accounts.get(incident.account_id) if incident.account_id is not None else None
            if account is None and item is not None and item.account_id is not None:
                account = accounts.get(item.account_id)
            linked = vip_map[incident.id]
            allowed = list(linked) if scopes is None else [vip_id for vip_id in linked if vip_id in scopes]
            visible = sorted(allowed, key=str)
            explanation = redact_vip_names(incident.explanation, hidden_names, visible_names)
            leak_masked = item is not None and item.id in leak_item_ids
            display_item = _masked_item(item) if leak_masked and item is not None else item
            setattr(incident, "vip_ids", visible)  # noqa: B010
            setattr(incident, "attached_items", [])  # noqa: B010
            setattr(incident, "item", display_item)  # noqa: B010
            setattr(incident, "account", account)  # noqa: B010
            assignee = assignees.get(incident.assignee_id) if incident.assignee_id is not None else None
            setattr(incident, "assignee", assignee)  # noqa: B010
            views.append(
                IncidentView(incident=incident, explanation=explanation, vip_ids=visible, leak_item_masked=leak_masked)
            )
        return views

    def list_incidents(
        self,
        user: User,
        filters: IncidentFilters,
        *,
        sort: str = "time",
        cursor: str | None = None,
        limit: int = 50,
    ) -> tuple[list[IncidentView], str | None]:
        scopes = scoped_vip_ids(self.session, user)
        stmt = self._apply_filters(select(Incident), filters)
        scope = self._scope_condition(scopes)
        if scope is not None:
            stmt = stmt.where(scope)

        severity_rank = case(
            *[(Incident.severity == name, rank) for name, rank in SEVERITY_RANKS.items()],
            else_=0,
        )
        if sort == "severity":
            stmt = stmt.order_by(severity_rank.desc(), Incident.created_at.desc(), Incident.id.desc())
        else:
            stmt = stmt.order_by(Incident.created_at.desc(), Incident.id.desc())

        if cursor:
            cursor_values = _decode_cursor(cursor)
            cursor_id = uuid.UUID(cursor_values["id"])
            if sort == "severity":
                stmt = stmt.where(
                    tuple_(severity_rank, Incident.created_at, Incident.id)
                    < tuple_(
                        literal(cursor_values["rank"]),
                        literal(cursor_values["ts"]),
                        literal(cursor_id),
                    )
                )
            else:
                stmt = stmt.where(
                    tuple_(Incident.created_at, Incident.id) < tuple_(literal(cursor_values["ts"]), literal(cursor_id))
                )

        rows = list(self.session.execute(stmt.limit(limit + 1)).scalars())
        next_cursor = None
        if len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            next_cursor = _encode_cursor(sort, SEVERITY_RANKS.get(last.severity.value, 0), last.created_at, last.id)
        return self._enrich(rows, scopes), next_cursor

    def get_incident(self, user: User, incident_id: uuid.UUID) -> Incident:
        return self._scoped_incident(incident_id, scoped_vip_ids(self.session, user))

    def view_for(self, user: User, incident: Incident) -> IncidentView:
        """Return the incident as this caller may see it.

        The view carries only the caller's own VIP ids and an explanation with
        the names of the other VIPs redacted.
        """

        return self._enrich([incident], scoped_vip_ids(self.session, user))[0]

    def _scoped_incident(
        self, incident_id: uuid.UUID, scopes: set[uuid.UUID] | None, *, for_update: bool = False
    ) -> Incident:
        """Return the incident if the caller may see it.

        A missing incident and an incident outside the caller's scope raise
        the same error, so the response cannot tell a scoped reader which
        incident ids exist. The real reason is logged server-side.
        """

        if for_update:
            incident = self.session.execute(
                select(Incident)
                .where(Incident.id == incident_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one_or_none()
        else:
            incident = self.session.get(Incident, incident_id)
        if incident is None:
            _log.warning("incident_not_found", incident_id=str(incident_id), reason="missing")
            raise IncidentNotFoundError(f"incident {incident_id} not found")
        if (
            scopes is not None
            and not self.session.execute(
                select(IncidentVip.incident_id)
                .where(IncidentVip.incident_id == incident_id)
                .where(IncidentVip.vip_id.in_(scopes))
            ).first()
        ):
            _log.warning("incident_not_found", incident_id=str(incident_id), reason="out_of_scope")
            raise IncidentNotFoundError(f"incident {incident_id} not found")
        return incident

    def _reveal_allowed(self, user: User, detection: Detection, incident_vip_ids: list[uuid.UUID]) -> bool:
        if user.role is UserRole.VIEWER:
            return False
        if user.role is UserRole.ADMIN:
            return True
        if detection.vip_id is not None:
            return can_reveal_sensitive(self.session, user, detection.vip_id)
        return any(can_reveal_sensitive(self.session, user, vip_id) for vip_id in incident_vip_ids)

    def _can_reveal_entry(self, user: User, entry_vip_id: uuid.UUID) -> bool:
        if user.role is UserRole.VIEWER:
            return False
        return can_reveal_sensitive(self.session, user, entry_vip_id)

    def _detection_view(
        self,
        user: User,
        detection: Detection,
        incident_vip_ids: list[uuid.UUID],
        visible_vip_ids: set[uuid.UUID] | None = None,
        drop_spans: bool = False,
    ) -> DetectionView:
        entries = _reveal_entries(detection.details)
        detection_allowed: bool | None = None
        entry_allowed: dict[uuid.UUID, bool] = {}
        revealable: list[bool] = []
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("enc"), dict):
                revealable.append(False)
                continue
            present, entry_vip = _entry_vip_id(entry)
            if present:
                if entry_vip is None:
                    revealable.append(False)
                    continue
                if entry_vip not in entry_allowed:
                    entry_allowed[entry_vip] = self._can_reveal_entry(user, entry_vip)
                revealable.append(entry_allowed[entry_vip])
                continue
            if detection_allowed is None:
                detection_allowed = self._reveal_allowed(user, detection, incident_vip_ids)
            revealable.append(detection_allowed)
        sanitize_visible = visible_vip_ids if detection.detector in LEAK_DETECTORS else None
        return DetectionView(
            id=detection.id,
            detector=detection.detector,
            model_version=detection.model_version,
            input_variant=detection.input_variant,
            score=detection.score,
            label=detection.label,
            spans=[] if drop_spans else list(detection.spans or []),
            details=_sanitize_details(detection.details, sanitize_visible),
            revealable=revealable,
            created_at=detection.created_at,
        )

    def _record_reveal_denial(
        self,
        user: User,
        incident: Incident,
        detection: Detection,
        finding_index: int,
        entry_vip_raw: object,
        reason: str,
    ) -> None:
        record(
            self.session,
            action="detection.reveal_denied",
            target=str(detection.id),
            details={
                "incident_id": str(incident.id),
                "detection_id": str(detection.id),
                "finding_index": finding_index,
                "detector": detection.detector,
                "entry_vip_id": str(entry_vip_raw) if entry_vip_raw is not None else None,
                "reason": reason,
            },
            actor_id=user.id,
        )
        self.session.flush()
        self.session.commit()
        _log.warning(
            "detection_reveal_forbidden",
            incident_id=str(incident.id),
            detection_id=str(detection.id),
            finding_index=finding_index,
            reason=reason,
        )

    @staticmethod
    def _detection_attached(incident: Incident, detection: Detection) -> bool:
        if incident.subject_type is IncidentSubject.ACCOUNT:
            return detection.account_id == incident.account_id and detection.vip_id == incident.subject_vip_id
        return (incident.item_id is not None and detection.item_id == incident.item_id) or (
            incident.account_id is not None and detection.account_id == incident.account_id
        )

    def reveal(self, user: User, incident_id: uuid.UUID, detection_id: uuid.UUID, finding_index: int) -> RevealResult:
        """Reveal one encrypted finding after scope, grant, and index checks.

        Existence, attachment, and scope are answered first with the detail
        route's generic 404. When the selected entry carries a ``vip_id``
        (fingerprint matches), that entry VIP is the permission basis alone;
        otherwise the detection-level rule applies. Missing entries then
        answer 404 and decryption failures a generic 409. Successful reveals
        write an audit row carrying the masked preview and entry VIP only;
        entry-VIP denials write a denial audit row.
        """

        scopes = scoped_vip_ids(self.session, user)
        incident = self._scoped_incident(incident_id, scopes)
        detection = self.session.get(Detection, detection_id)
        if detection is None or not self._detection_attached(incident, detection):
            _log.warning("detection_not_found", incident_id=str(incident_id), detection_id=str(detection_id))
            raise RevealNotFoundError("detection not found")
        incident_vip_ids = list(
            self.session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == incident.id)).scalars()
        )
        entries = _reveal_entries(detection.details)
        entry_vip_id: uuid.UUID | None = None
        selected = entries[finding_index] if 0 <= finding_index < len(entries) else None
        _present, parsed_entry_vip = _entry_vip_id(selected) if isinstance(selected, dict) else (False, None)
        if _present:
            if parsed_entry_vip is None:
                invalid_vip_raw = selected.get("vip_id") if isinstance(selected, dict) else None
                self._record_reveal_denial(
                    user, incident, detection, finding_index, invalid_vip_raw, "invalid_entry_vip_id"
                )
                raise RevealForbiddenError("insufficient reveal permission")
            entry_vip_id = parsed_entry_vip
            if not self._can_reveal_entry(user, entry_vip_id):
                self._record_reveal_denial(
                    user, incident, detection, finding_index, entry_vip_id, "insufficient_reveal_permission"
                )
                raise RevealForbiddenError("insufficient reveal permission")
        elif not self._reveal_allowed(user, detection, incident_vip_ids):
            _log.warning("detection_reveal_forbidden", incident_id=str(incident_id), detection_id=str(detection_id))
            raise RevealForbiddenError("insufficient reveal permission")
        if finding_index < 0 or finding_index >= len(entries):
            raise RevealNotFoundError("finding not found")
        entry = entries[finding_index]
        if not isinstance(entry, dict) or not isinstance(entry.get("enc"), dict):
            raise RevealNotFoundError("finding not found")
        masked_raw = entry.get("masked")
        masked = masked_raw if isinstance(masked_raw, str) else ""
        category_raw = entry.get("type") or entry.get("kind") or detection.label or detection.detector
        category = str(category_raw)
        try:
            service = self.encryption if self.encryption is not None else get_encryption_service()
            envelope = entry["enc"]
            if isinstance(envelope, dict) and envelope.get("aad"):
                kind_for_aad = entry.get("type") or entry.get("kind") or ""
                aad = entry_aad(
                    detection.item_id, detection.detector, detection.input_variant, finding_index, kind_for_aad
                )
                value = service.decrypt(envelope, aad=aad)
            else:
                value = service.decrypt(envelope)
        except Exception as error:
            _log.warning(
                "detection_reveal_decrypt_failed",
                incident_id=str(incident_id),
                detection_id=str(detection_id),
                finding_index=finding_index,
            )
            raise RevealIntegrityError("encrypted value cannot be decrypted") from error
        record(
            self.session,
            action="detection.revealed",
            target=str(detection.id),
            details={
                "incident_id": str(incident.id),
                "detection_id": str(detection.id),
                "finding_index": finding_index,
                "category": category,
                "masked": masked,
                "detector": detection.detector,
                "entry_vip_id": str(entry_vip_id) if entry_vip_id is not None else None,
            },
            actor_id=user.id,
        )
        self.session.flush()
        _log.info(
            "detection_revealed",
            incident_id=str(incident.id),
            detection_id=str(detection.id),
            finding_index=finding_index,
            category=category,
            masked=masked,
        )
        return RevealResult(value=value, masked=masked, category=category)

    def detail(self, user: User, incident_id: uuid.UUID) -> dict[str, Any]:
        """Return one scoped incident with its detections, history, and notes.

        An account incident shows only the detections recorded for its
        subject VIP: impersonation detections always carry that VIP, and a
        detection without one belongs to no subject VIP, so matching the
        subject VIP strictly keeps another VIP's impersonation evidence for
        the same suspect account out of this incident for every reader.
        Item incidents keep their item detections.
        """

        scopes = scoped_vip_ids(self.session, user)
        incident = self._scoped_incident(incident_id, scopes)
        view = self._enrich([incident], scopes)[0]
        if incident.subject_type is IncidentSubject.ACCOUNT:
            subject_vip_detections = select(Detection).where(
                Detection.account_id == incident.account_id,
                Detection.vip_id == incident.subject_vip_id,
            )
            detections = list(self.session.execute(subject_vip_detections).scalars())
        else:
            detections = list(
                self.session.execute(
                    select(Detection).where(
                        or_(
                            Detection.item_id == incident.item_id,
                            Detection.account_id == incident.account_id,
                        )
                    )
                ).scalars()
            )
        account_id = incident.account_id
        if account_id is None and incident.item_id is not None:
            item = self.session.get(Item, incident.item_id)
            account_id = item.account_id if item else None
        account = self.session.get(Account, account_id) if account_id else None
        campaign = self.session.get(Campaign, incident.campaign_id) if incident.campaign_id else None
        history = list(
            self.session.execute(
                select(IncidentEvent).where(IncidentEvent.incident_id == incident_id).order_by(IncidentEvent.at)
            ).scalars()
        )
        notes = list(
            self.session.execute(
                select(IncidentNote).where(IncidentNote.incident_id == incident_id).order_by(IncidentNote.created_at)
            ).scalars()
        )
        evidence = list(
            self.session.execute(
                select(EvidenceArtifact)
                .where(EvidenceArtifact.incident_id == incident_id)
                .order_by(EvidenceArtifact.captured_at)
            ).scalars()
        )
        attached_rows = list(
            self.session.execute(
                select(IncidentItem)
                .where(IncidentItem.incident_id == incident_id)
                .order_by(IncidentItem.attached_at, IncidentItem.item_id)
            ).scalars()
        )
        attached_views: list[AttachedItemView] = []
        if attached_rows:
            attached_item_ids = [item_row.item_id for item_row in attached_rows]
            attached_items_by_id = {
                row.id: row
                for row in self.session.execute(select(Item).where(Item.id.in_(attached_item_ids))).scalars()
            }
            item_incidents_by_item = {
                row.item_id: row
                for row in self.session.execute(
                    select(Incident).where(
                        Incident.subject_type == IncidentSubject.ITEM,
                        Incident.item_id.in_(attached_item_ids),
                    )
                ).scalars()
                if row.item_id is not None
            }
            attached_leak_item_ids = {
                attached_id
                for attached_id in self.session.execute(
                    select(Detection.item_id).where(
                        Detection.item_id.in_(attached_item_ids),
                        Detection.detector.in_(LEAK_DETECTORS),
                    )
                ).scalars()
                if attached_id is not None
            }
            for item_row in attached_rows:
                item_incident = item_incidents_by_item.get(item_row.item_id)
                attached_item = attached_items_by_id.get(item_row.item_id)
                if attached_item is not None and attached_item.id in attached_leak_item_ids:
                    attached_item = _masked_item(attached_item)
                attached_views.append(
                    AttachedItemView(
                        item=attached_item,
                        item_risk=item_row.item_risk,
                        attached_at=item_row.attached_at,
                        merged_into_id=item_incident.merged_into_id if item_incident is not None else None,
                        item_incident_id=item_incident.id if item_incident is not None else None,
                    )
                )
        setattr(incident, "attached_items", attached_views)  # noqa: B010
        author_pending = False
        if incident.subject_type is IncidentSubject.ITEM and account_id is not None and view.vip_ids:
            author_pending = (
                self.session.execute(
                    select(AccountVipScore.account_id).where(
                        AccountVipScore.account_id == account_id,
                        AccountVipScore.vip_id.in_(view.vip_ids),
                        AccountVipScore.state == ScoreState.PENDING_EMBEDDINGS,
                    )
                ).first()
                is not None
            )
        setattr(incident, "author_impersonation_pending", author_pending)  # noqa: B010
        incident_vip_ids = list(
            self.session.execute(select(IncidentVip.vip_id).where(IncidentVip.incident_id == incident.id)).scalars()
        )
        visible_vip_ids: set[uuid.UUID] | None = None if scopes is None else set(view.vip_ids)
        span_leak_item_ids = {
            row.item_id for row in detections if row.detector in LEAK_DETECTORS and row.item_id is not None
        }
        if view.leak_item_masked and incident.item_id is not None:
            span_leak_item_ids.add(incident.item_id)
        detection_views = [
            self._detection_view(
                user,
                row,
                incident_vip_ids,
                visible_vip_ids=visible_vip_ids,
                drop_spans=row.item_id is not None and row.item_id in span_leak_item_ids,
            )
            for row in detections
        ]
        return {
            "incident": view,
            "detections": detection_views,
            "account": account,
            "campaign": campaign,
            "history": history,
            "notes": notes,
            "evidence": evidence,
            "attached_items": attached_views,
        }

    def confirm_impersonation(self, user: User, incident_id: uuid.UUID) -> IncidentView:
        """Record an analyst's confirmation that an account incident is impersonation.

        Confirmation is recorded once: a repeat confirm keeps the first
        confirmer and timestamp and writes neither a second audit row nor a
        second update event. Concurrent confirms are serialized by locking
        the incident row, so the loser re-reads the confirmed state and is a
        no-op. The ``confirmed`` change is payload-only (an outbox event);
        confirmation writes no ``incident_events`` row.
        """

        incident = self._scoped_incident(incident_id, scoped_vip_ids(self.session, user), for_update=True)
        if user.role not in EDIT_ROLES:
            raise InvalidTransitionError("viewers cannot confirm impersonation")
        if incident.subject_type is not IncidentSubject.ACCOUNT:
            raise InvalidTransitionError("impersonation confirmation requires an account incident")
        if incident.impersonation_confirmed_at is None:
            confirmed_at = datetime.now(UTC)
            incident.impersonation_confirmed_by = user.id
            incident.impersonation_confirmed_at = confirmed_at
            record(
                self.session,
                action="incident.impersonation_confirmed",
                target=str(incident.id),
                details={
                    "incident_id": str(incident.id),
                    "account_id": str(incident.account_id) if incident.account_id is not None else None,
                    "subject_vip_id": str(incident.subject_vip_id) if incident.subject_vip_id is not None else None,
                    "confirmed_at": confirmed_at.isoformat(),
                },
                actor_id=user.id,
            )
            self._publish_update(incident, IncidentChange.CONFIRMED, actor_id=user.id)
        return self.view_for(user, incident)

    def transition_status(
        self,
        user: User,
        incident_id: uuid.UUID,
        target: IncidentStatus,
        *,
        reason: str | None = None,
        outcome: IncidentOutcome | None = None,
    ) -> IncidentView:
        """Move an incident to another status and return it as the caller sees it."""

        incident = self._transition(user, incident_id, target, reason=reason, outcome=outcome)
        return self.view_for(user, incident)

    def _transition(
        self,
        user: User,
        incident_id: uuid.UUID,
        target: IncidentStatus,
        *,
        reason: str | None = None,
        outcome: IncidentOutcome | None = None,
    ) -> Incident:
        incident = self.get_incident(user, incident_id)
        if incident.merged_into_id is not None:
            raise MergeReadOnlyError("merged incidents are read-only apart from notes")
        if user.role not in EDIT_ROLES:
            raise InvalidTransitionError("viewers cannot change incident status")

        current = incident.status
        if target not in ALLOWED_TRANSITIONS.get(current, set()):
            raise InvalidTransitionError(f"cannot move from {current.value} to {target.value}")

        if current in REOPEN_FROM:
            if user.role not in REOPEN_ROLES:
                raise InvalidTransitionError("only a Lead or Admin can reopen an incident")
            if not reason:
                raise InvalidTransitionError("reopening requires a reason")
        if target is IncidentStatus.RESOLVED:
            if outcome is None:
                raise OutcomeRequiredError("resolving requires an outcome")
            if outcome is IncidentOutcome.BELOW_THRESHOLD:
                raise OutcomeRequiredError("'below_threshold' is a system-only outcome")
            incident.outcome = outcome

        incident.status = target
        self.session.add(
            IncidentEvent(
                incident_id=incident.id,
                actor_id=user.id,
                event_type=IncidentEventType.STATUS_CHANGE,
                from_value={"status": current.value},
                to_value={"status": target.value, "outcome": outcome.value if outcome else None},
                reason=reason,
            )
        )
        if target is IncidentStatus.FALSE_POSITIVE:
            self.session.add(
                Label(
                    item_id=incident.item_id,
                    incident_id=incident.id,
                    account_id=incident.account_id,
                    labeller_id=user.id,
                    label=LabelKind.FALSE_POSITIVE,
                )
            )
            if (
                incident.subject_type is IncidentSubject.ACCOUNT
                and incident.account_id is not None
                and incident.subject_vip_id is not None
            ):
                account = self.session.get(Account, incident.account_id)
                self.session.add(
                    SuppressionRule(
                        scope=SuppressionScope.ACCOUNT,
                        match={
                            "account_id": str(incident.account_id),
                            "vip_id": str(incident.subject_vip_id),
                            "profile_hash": account.profile_hash if account is not None else None,
                        },
                        reason="false_positive account incident",
                        expires_at=datetime.now(UTC) + timedelta(days=SUPPRESSION_EXPIRY_DAYS),
                        created_by=user.id,
                    )
                )
        self._publish_update(incident, IncidentChange.STATUS, actor_id=user.id)
        return incident

    def assign(self, user: User, incident_id: uuid.UUID, assignee_id: uuid.UUID) -> IncidentView:
        """Assign an incident and return it as the caller sees it."""

        incident = self._assign(user, incident_id, assignee_id)
        return self.view_for(user, incident)

    def _assign(self, user: User, incident_id: uuid.UUID, assignee_id: uuid.UUID) -> Incident:
        incident = self.get_incident(user, incident_id)
        if incident.merged_into_id is not None:
            raise MergeReadOnlyError("merged incidents are read-only apart from notes")
        if user.role not in EDIT_ROLES:
            raise InvalidTransitionError("viewers cannot assign incidents")
        if self.session.get(User, assignee_id) is None:
            raise IncidentNotFoundError(f"assignee {assignee_id} not found")
        previous = incident.assignee_id
        incident.assignee_id = assignee_id
        self.session.add(
            IncidentEvent(
                incident_id=incident.id,
                actor_id=user.id,
                event_type=IncidentEventType.ASSIGN,
                from_value={"assignee_id": str(previous) if previous else None},
                to_value={"assignee_id": str(assignee_id)},
            )
        )
        self._publish_update(incident, IncidentChange.ASSIGNED, actor_id=user.id, assignee_id=assignee_id)
        return incident

    def add_note(self, user: User, incident_id: uuid.UUID, body: str) -> IncidentNote:
        incident = self.get_incident(user, incident_id)
        note = IncidentNote(incident_id=incident.id, author_id=user.id, body=body)
        self.session.add(note)
        self.session.flush()
        self.session.add(
            IncidentEvent(
                incident_id=incident.id,
                actor_id=user.id,
                event_type=IncidentEventType.NOTE,
                to_value={"note_id": str(note.id)},
            )
        )
        self._publish_update(incident, IncidentChange.NOTE, actor_id=user.id)
        return note

    def bulk_transition(
        self,
        user: User,
        incident_ids: list[uuid.UUID],
        target: IncidentStatus,
        *,
        reason: str | None = None,
        outcome: IncidentOutcome | None = None,
    ) -> tuple[int, list[str]]:
        """Apply one transition to every incident and report the failures per item.

        The response carries an applied count and one error string per item,
        so an incident the caller may not touch is reported like any other
        failure instead of failing the whole request. An incident that is
        missing and one outside the caller's scope carry the same error
        string, so the response cannot be used to probe for incident ids.
        """

        applied = 0
        errors: list[str] = []
        targets: set[uuid.UUID] = set()
        for incident_id in incident_ids:
            incident = self.session.get(Incident, incident_id)
            if incident is None:
                errors.append(f"incident {incident_id} not found")
                continue
            live_id = incident.merged_into_id or incident.id
            if live_id in targets:
                continue
            targets.add(live_id)
            try:
                self._transition(user, live_id, target, reason=reason, outcome=outcome)
                applied += 1
            except IncidentNotFoundError:
                errors.append(f"incident {incident_id} not found")
            except (
                InvalidTransitionError,
                OutcomeRequiredError,
                MergeReadOnlyError,
            ) as error:
                errors.append(f"{incident_id}: {error}")
        return applied, errors

    def _publish_update(
        self,
        incident: Incident,
        change: IncidentChange,
        *,
        actor_id: uuid.UUID | None = None,
        assignee_id: uuid.UUID | None = None,
    ) -> None:
        event = build_incident_event(
            self.session,
            incident,
            change,
            actor_id=actor_id,
            assignee_id=assignee_id,
        )
        enqueue(self.session, INCIDENT_UPDATED, event.model_dump(mode="json", by_alias=True))


def _encode_cursor(sort: str, rank: int, created_at: datetime, incident_id: uuid.UUID) -> str:
    payload = json.dumps({"sort": sort, "rank": rank, "ts": created_at.isoformat(), "id": str(incident_id)})
    return base64.urlsafe_b64encode(payload.encode()).decode()


def _decode_cursor(cursor: str) -> dict[str, Any]:
    decoded: dict[str, Any] = json.loads(base64.urlsafe_b64decode(cursor.encode()).decode())
    decoded["ts"] = datetime.fromisoformat(decoded["ts"])
    return decoded
