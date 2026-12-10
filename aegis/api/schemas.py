"""Request and response models for the API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import idna
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    AliasKind,
    FingerprintKind,
    IncidentEventType,
    IncidentOutcome,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
    ReferenceMediaKind,
    Sensitivity,
    Severity,
    Source,
    SourceHealthStatus,
    SubmissionKind,
    SubmissionStatus,
    UserRole,
)
from aegis.common.text import MAX_EXTRACTED_TEXT_CHARS, has_control_chars, strip_control_chars


class VipCreate(BaseModel):
    name: str = Field(min_length=1)
    sensitivity: Sensitivity = Sensitivity.NORMAL
    monitoring_active: bool = True


class VipUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1)
    sensitivity: Sensitivity | None = None
    monitoring_active: bool | None = None


class VipRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    sensitivity: Sensitivity
    monitoring_active: bool
    config_version: int
    created_at: datetime


class AliasCreate(BaseModel):
    alias: str = Field(min_length=1)
    kind: AliasKind
    is_ambiguous: bool = False


class AliasRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    vip_id: uuid.UUID
    alias: str
    kind: AliasKind
    is_ambiguous: bool


class ContextKeywordCreate(BaseModel):
    keyword: str = Field(min_length=1)


class ContextKeywordRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    vip_id: uuid.UUID
    keyword: str


def _canonical_label(label: str) -> str:
    """Return the one stored form of one domain label.

    A unicode label is IDNA-encoded with UTS-46, so ``faß`` becomes
    ``xn--fa-hia``. An ASCII ``xn--`` label is decoded and re-encoded,
    so only the canonical punycode of a label survives and a malformed
    A-label is rejected. Any other ASCII label is returned unchanged.
    """

    if not label.isascii():
        try:
            return idna.encode(label, uts46=True).decode("ascii")
        except (UnicodeError, ValueError) as error:
            raise ValueError(f"invalid domain label {label!r}") from error
    if not label.startswith("xn--"):
        return label
    try:
        decoded = idna.decode(label)
        encoded = idna.encode(decoded, uts46=True).decode("ascii")
    except (UnicodeError, ValueError) as error:
        raise ValueError(f"invalid domain label {label!r}") from error
    if encoded.lower() != label.lower():
        raise ValueError(f"invalid domain label {label!r}")
    return encoded


def canonical_domain(value: str) -> str:
    """Return the one stored form of a VIP domain, or raise ``ValueError``.

    Canonicalisation is strip, lowercase, drop one trailing dot, then
    IDNA-encode each label with UTS-46 (``idna`` package), so a domain
    and its unicode or punycode spelling share one stored form. Empty
    input, schemes, ports, paths, queries, fragments, userinfo,
    whitespace anywhere, underscores, empty or over-long labels,
    leading/trailing hyphens, malformed ``xn--`` labels, and totals
    over 253 characters are rejected. Create, list-compare, and delete
    all go through this helper so a stored punycode domain can be
    addressed by its unicode, upper-case, or trailing-dot form.
    """

    candidate = value.strip().lower()
    if not candidate:
        raise ValueError("domain must not be empty")
    if any(char.isspace() for char in candidate):
        raise ValueError("domain must not contain whitespace")
    if any(char in candidate for char in ("/", "?", "#", "@", ":", "_")):
        raise ValueError("domain must be a bare host name without scheme, port, path, query, fragment, or userinfo")
    candidate = candidate.removesuffix(".")
    if not candidate:
        raise ValueError("domain must not be empty")
    labels: list[str] = []
    for label in candidate.split("."):
        if not label:
            raise ValueError("domain labels must not be empty")
        encoded = _canonical_label(label)
        if not encoded or len(encoded) > 63:
            raise ValueError("domain labels must be between 1 and 63 characters")
        if encoded.startswith("-") or encoded.endswith("-"):
            raise ValueError("domain labels must not start or end with a hyphen")
        if not all(char.isascii() and (char.isalnum() or char == "-") for char in encoded):
            raise ValueError("domain labels may only contain letters, digits, and hyphens")
        labels.append(encoded)
    canonical = ".".join(labels)
    if len(canonical) > 253:
        raise ValueError("domain must be at most 253 characters")
    return canonical


class DomainCreate(BaseModel):
    domain: str = Field(min_length=1)

    @field_validator("domain")
    @classmethod
    def _canonical_domain(cls, value: str) -> str:
        return canonical_domain(value)


class DomainRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    vip_id: uuid.UUID
    domain: str


class SourceHealthRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source: Source
    status: SourceHealthStatus
    last_item_at: datetime | None
    last_error: str | None
    consecutive_failures: int
    checked_at: datetime


class OfficialAccountCreate(BaseModel):
    source: Source
    platform_account_id: str = Field(min_length=1)
    handle: str | None = None
    display_name: str | None = None
    bio: str | None = None
    avatar_object_key: str | None = None
    verification_evidence: str | None = None


class OfficialAccountRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    vip_id: uuid.UUID
    source: Source
    platform_account_id: str
    handle: str | None
    display_name: str | None
    bio: str | None
    verification_evidence: str | None
    profile_refreshed_at: datetime | None
    verified_at: datetime | None


class ReferenceMediaRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    vip_id: uuid.UUID
    object_key: str
    kind: ReferenceMediaKind
    phash: str | None
    dhash: str | None
    created_at: datetime


class FingerprintCreate(BaseModel):
    kind: FingerprintKind
    value: str = Field(min_length=1)


class FingerprintRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    vip_id: uuid.UUID
    kind: FingerprintKind
    salt_id: str
    created_at: datetime


class AccountSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source: Source
    platform_account_id: str
    handle: str | None
    display_name: str | None


class ItemSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source: Source
    platform_item_id: str
    url: str | None
    text: str | None
    language: str | None
    collected_at: datetime


class UserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str | None
    role: UserRole


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    subject_type: IncidentSubject
    item_id: uuid.UUID | None
    account_id: uuid.UUID | None
    source: Source
    language: str | None
    risk_score: float
    severity: Severity
    threat_types: list[str]
    explanation: str | None
    status: IncidentStatus
    assignee_id: uuid.UUID | None
    campaign_id: uuid.UUID | None
    outcome: IncidentOutcome | None
    below_threshold: bool
    merged_into_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    vip_ids: list[uuid.UUID] = Field(default_factory=list)
    item: ItemSummary | None = None
    assignee: UserSummary | None = None
    account: AccountSummary | None = None


class DetectionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    detector: str
    model_version: str
    input_variant: InputVariant
    score: float
    label: str | None
    spans: list[Any]
    details: dict[str, Any]
    created_at: datetime


class IncidentEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_type: IncidentEventType
    actor_id: uuid.UUID | None
    from_value: dict[str, Any] | None
    to_value: dict[str, Any] | None
    reason: str | None
    at: datetime


class IncidentNoteRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    author_id: uuid.UUID | None
    body: str
    created_at: datetime


class EvidenceArtifactRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kind: str
    object_key: str
    sha256: str
    size: int
    captured_at: datetime


class CampaignSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    status: str
    coordination_score: float | None
    account_count: int
    item_count: int


class IncidentDetailResponse(BaseModel):
    incident: IncidentRead
    detections: list[DetectionRead]
    account: AccountSummary | None
    campaign: CampaignSummary | None
    history: list[IncidentEventRead]
    notes: list[IncidentNoteRead]
    evidence: list[EvidenceArtifactRead]


class IncidentListResponse(BaseModel):
    items: list[IncidentRead]
    next_cursor: str | None


class StatusChangeRequest(BaseModel):
    status: IncidentStatus
    reason: str | None = None
    outcome: IncidentOutcome | None = None


class AssignRequest(BaseModel):
    assignee_id: uuid.UUID


class NoteCreate(BaseModel):
    body: str = Field(min_length=1)


class BulkStatusRequest(BaseModel):
    incident_ids: list[uuid.UUID] = Field(min_length=1)
    status: IncidentStatus
    reason: str | None = None
    outcome: IncidentOutcome | None = None


class BulkStatusResponse(BaseModel):
    applied: int
    errors: list[str]


class UserCreate(BaseModel):
    email: str
    password: str = Field(min_length=8)
    role: UserRole
    display_name: str | None = None


class UserUpdate(BaseModel):
    display_name: str | None = None
    role: UserRole | None = None
    is_active: bool | None = None


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str | None
    role: UserRole
    mfa_enabled: bool
    is_active: bool
    created_at: datetime


class ScopeAssignRequest(BaseModel):
    can_reveal_sensitive: bool = False


class UserScopeRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: uuid.UUID
    vip_id: uuid.UUID
    can_reveal_sensitive: bool


class MeResponse(BaseModel):
    user: UserRead
    scopes: list[UserScopeRead]


class SubmissionCreate(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    vip_id: uuid.UUID | None = None
    note: str | None = Field(default=None, max_length=2000)
    analyst_text: str | None = Field(default=None, max_length=MAX_EXTRACTED_TEXT_CHARS)

    @field_validator("url")
    @classmethod
    def _no_control_chars(cls, value: str) -> str:
        if has_control_chars(value):
            raise ValueError("url must not contain control characters")
        return value

    @field_validator("analyst_text", "note")
    @classmethod
    def _blank_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = strip_control_chars(value).strip()
        return stripped or None


class SubmissionPatch(BaseModel):
    analyst_text: str = Field(min_length=1, max_length=MAX_EXTRACTED_TEXT_CHARS)

    @field_validator("analyst_text")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        stripped = strip_control_chars(value).strip()
        if not stripped:
            raise ValueError("analyst_text must not be blank")
        return stripped


class SubmissionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    url: str
    normalized_url: str
    kind: SubmissionKind
    submitted_by: uuid.UUID
    vip_id: uuid.UUID | None
    note: str | None
    analyst_text: str | None
    status: SubmissionStatus
    extractor: str | None
    error: str | None
    item_dedup_key: str | None
    account_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class SubmissionDetailResponse(BaseModel):
    submission: SubmissionRead
    item: ItemSummary | None = None
    incident: IncidentRead | None = None
    account: AccountSummary | None = None


class AlertDeliveryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    channel: AlertChannel
    status: AlertDeliveryStatus
    kind: AlertDeliveryKind | None
    attempts: int
    sent_at: datetime | None


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    rule_id: uuid.UUID | None
    incident_ids: list[uuid.UUID]
    group_key: str
    vip_id: uuid.UUID | None
    severity: Severity | None
    threat_type: str | None
    kind: AlertKind | None
    window_ends_at: datetime | None
    created_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by: uuid.UUID | None
    escalated_at: datetime | None
    digest_sent_at: datetime | None
    deliveries: list[AlertDeliveryRead] = Field(default_factory=list)
