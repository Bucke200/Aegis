"""Request and response models for the API."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import idna
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    AlertScope,
    AliasKind,
    CaptureStatus,
    CaptureTrigger,
    DigestInterval,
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
    source_removed: bool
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


class EvidenceManifestRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: uuid.UUID
    version: int
    manifest_sha256: str
    prev_manifest_sha256: str | None
    created_at: datetime


class EvidenceCaptureRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    request_id: uuid.UUID
    trigger: CaptureTrigger
    status: CaptureStatus
    attempts: int
    last_error: str | None
    manifest_version: int | None
    requested_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class EvidenceDetailResponse(BaseModel):
    incident_id: uuid.UUID
    artifacts: list[EvidenceArtifactRead]
    manifests: list[EvidenceManifestRead]
    captures: list[EvidenceCaptureRead]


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


SLACK_USER_ID_PATTERN = re.compile(r"^[UW][A-Z0-9]{8,16}$")


def validate_slack_user_id(value: str | None) -> str | None:
    """Return a stripped Slack user ID, or None for a blank clearing value."""

    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if not SLACK_USER_ID_PATTERN.match(stripped):
        raise ValueError("slack_user_id must match ^[UW][A-Z0-9]{8,16}$")
    return stripped


def slack_user_id_change(value: str | None, *, supplied: bool) -> str | None:
    """The Slack user ID change carried by a request body.

    ``None`` leaves the stored ID untouched, whether the field was absent or
    explicitly null. An empty string is the explicit clear value and nulls
    the stored ID. Both PATCH paths use this representation.
    """

    if not supplied:
        return None
    return value


def normalize_slack_user_id_input(value: str | None) -> str | None:
    """Validate a Slack user ID, keeping a blank string as the clear value."""

    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return ""
    return validate_slack_user_id(stripped)


class UserCreate(BaseModel):
    email: str
    password: str = Field(min_length=8)
    role: UserRole
    display_name: str | None = None


class UserUpdate(BaseModel):
    display_name: str | None = None
    role: UserRole | None = None
    is_active: bool | None = None
    slack_user_id: str | None = Field(
        default=None,
        description="Omit or null to leave unchanged; empty string clears the Slack user ID",
    )

    @field_validator("slack_user_id")
    @classmethod
    def _validate_slack_user_id(cls, value: str | None) -> str | None:
        return normalize_slack_user_id_input(value)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str | None
    role: UserRole
    mfa_enabled: bool
    slack_user_id: str | None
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


class MeUpdate(BaseModel):
    slack_user_id: str | None = Field(
        default=None,
        description="Omit or null to leave unchanged; empty string clears the Slack user ID",
    )

    @field_validator("slack_user_id")
    @classmethod
    def _validate_slack_user_id(cls, value: str | None) -> str | None:
        return normalize_slack_user_id_input(value)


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
    user_id: uuid.UUID | None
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


def _validate_channels(value: list[AlertChannel]) -> list[AlertChannel]:
    unsupported = [channel for channel in value if channel is AlertChannel.SMS]
    if unsupported:
        raise ValueError("sms is not a supported alert channel")
    seen: list[AlertChannel] = []
    for channel in value:
        if channel not in seen:
            seen.append(channel)
    return seen


def _validate_quiet_hours(value: dict[str, Any] | None) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("quiet_hours must be an object with start and end")
    normalized: dict[str, str] = {}
    for key in ("start", "end"):
        raw = value.get(key)
        if not isinstance(raw, str):
            raise ValueError("quiet_hours start and end must be HH:MM times")
        parts = raw.strip().split(":")
        if len(parts) != 2:
            raise ValueError("quiet_hours start and end must be HH:MM times")
        try:
            hour = int(parts[0])
            minute = int(parts[1])
        except ValueError as error:
            raise ValueError("quiet_hours start and end must be HH:MM times") from error
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError("quiet_hours start and end must be HH:MM times")
        normalized[key] = f"{hour:02d}:{minute:02d}"
    return normalized


def _validate_secondary_recipient(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    prefix, separator, address = candidate.partition(":")
    if not separator or prefix.strip().lower() not in {"email", "slack"} or not address.strip():
        raise ValueError("secondary_recipient must be email:<address> or slack:<id>")
    if any(character.isspace() for character in address.strip()):
        raise ValueError("secondary_recipient must be email:<address> or slack:<id>")
    return f"{prefix.strip().lower()}:{address.strip()}"


def _validate_timezone(value: str) -> str:
    candidate = value.strip()
    if not candidate:
        raise ValueError("timezone must not be empty")
    try:
        ZoneInfo(candidate)
    except (ZoneInfoNotFoundError, ValueError) as error:
        raise ValueError(f"unknown timezone {candidate!r}") from error
    return candidate


class AlertRuleRecipient(BaseModel):
    channel: AlertChannel
    address: str = Field(min_length=1)

    @field_validator("address")
    @classmethod
    def _strip_address(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("recipient address must not be empty")
        return stripped

    @field_validator("channel")
    @classmethod
    def _supported_channel(cls, value: AlertChannel) -> AlertChannel:
        if value is AlertChannel.SMS:
            raise ValueError("sms is not a supported alert channel")
        return value


class AlertRuleCreate(BaseModel):
    name: str = ""
    scope: AlertScope
    scope_id: uuid.UUID
    min_severity: Severity = Severity.MEDIUM
    channels: list[AlertChannel] = Field(default_factory=list)
    quiet_hours: dict[str, Any] | None = None
    escalation_after: int | None = Field(default=None, ge=0)
    secondary_recipient: str | None = None
    enabled: bool = True
    recipients: list[AlertRuleRecipient] = Field(default_factory=list)
    digest_severities: list[Severity] = Field(default_factory=list)
    digest_interval: DigestInterval | None = None
    timezone: str = "Asia/Kolkata"

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        return value.strip()

    @field_validator("channels")
    @classmethod
    def _channels(cls, value: list[AlertChannel]) -> list[AlertChannel]:
        return _validate_channels(value)

    @field_validator("quiet_hours")
    @classmethod
    def _quiet_hours(cls, value: dict[str, Any] | None) -> dict[str, str] | None:
        return _validate_quiet_hours(value)

    @field_validator("secondary_recipient")
    @classmethod
    def _secondary(cls, value: str | None) -> str | None:
        return _validate_secondary_recipient(value)

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, value: str) -> str:
        return _validate_timezone(value)

    @model_validator(mode="after")
    def _user_scope_recipients(self) -> AlertRuleCreate:
        """User-scope rules notify the owner only, so they carry no addresses."""

        if self.scope is AlertScope.USER:
            if self.recipients:
                raise ValueError("user-scope rules use the owner's default recipients")
            if self.secondary_recipient:
                raise ValueError("user-scope rules escalate to the owner's default recipients")
        return self


class AlertRuleUpdate(BaseModel):
    name: str | None = None
    scope: AlertScope | None = None
    scope_id: uuid.UUID | None = None
    min_severity: Severity | None = None
    channels: list[AlertChannel] | None = None
    quiet_hours: dict[str, Any] | None = None
    escalation_after: int | None = Field(default=None, ge=0)
    secondary_recipient: str | None = None
    enabled: bool | None = None
    recipients: list[AlertRuleRecipient] | None = None
    digest_severities: list[Severity] | None = None
    digest_interval: DigestInterval | None = None
    timezone: str | None = None

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str | None) -> str | None:
        return value.strip() if isinstance(value, str) else value

    @field_validator("channels")
    @classmethod
    def _channels(cls, value: list[AlertChannel] | None) -> list[AlertChannel] | None:
        return _validate_channels(value) if value is not None else None

    @field_validator("quiet_hours")
    @classmethod
    def _quiet_hours(cls, value: dict[str, Any] | None) -> dict[str, str] | None:
        return _validate_quiet_hours(value)

    @field_validator("secondary_recipient")
    @classmethod
    def _secondary(cls, value: str | None) -> str | None:
        return _validate_secondary_recipient(value)

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, value: str | None) -> str | None:
        return _validate_timezone(value) if value is not None else None


class AlertRuleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scope: AlertScope
    scope_id: uuid.UUID | None
    min_severity: Severity
    channels: list[str]
    quiet_hours: dict[str, Any] | None
    escalation_after: int | None
    secondary_recipient: str | None
    name: str
    enabled: bool
    recipients: list[AlertRuleRecipient]
    digest_severities: list[str]
    digest_interval: DigestInterval | None
    timezone: str
    created_by: uuid.UUID | None
    created_at: datetime
