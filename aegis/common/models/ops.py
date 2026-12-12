"""Evidence, custody, alerting, feedback, access control, outbox, and scheduler tables."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from aegis.common.db import Base
from aegis.common.models.base import CreatedAtMixin, UUIDPrimaryKeyMixin, enum_column
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    AlertScope,
    CaptureStatus,
    CaptureTrigger,
    CustodyAction,
    CustodyTargetType,
    DigestInterval,
    EvidenceKind,
    LabelKind,
    RemovalResult,
    RemovalStage,
    Severity,
    SuppressionScope,
    UserRole,
)


class EvidenceArtifact(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "evidence_artifacts"
    __table_args__ = (
        Index(
            "uq_evidence_artifacts_incident_kind_sha256",
            "incident_id",
            "kind",
            "sha256",
            unique=True,
        ),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[EvidenceKind] = mapped_column(enum_column(EvidenceKind, name="evidence_kind"), nullable=False)
    object_key: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class EvidenceManifest(Base):
    __tablename__ = "evidence_manifests"

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    manifest_object_key: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    prev_manifest_sha256: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    tsa_token: Mapped[str | None] = mapped_column(Text)


class EvidenceCapture(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "evidence_captures"
    __table_args__ = (Index("ix_evidence_captures_incident_requested", "incident_id", text("requested_at DESC")),)

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, unique=True)
    trigger: Mapped[CaptureTrigger] = mapped_column(enum_column(CaptureTrigger, name="capture_trigger"), nullable=False)
    status: Mapped[CaptureStatus] = mapped_column(
        enum_column(CaptureStatus, name="capture_status"), nullable=False, default=CaptureStatus.QUEUED
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    manifest_version: Mapped[int | None] = mapped_column(Integer)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SourceRemovalCheck(Base):
    __tablename__ = "source_removal_checks"

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    stage: Mapped[RemovalStage] = mapped_column(enum_column(RemovalStage, name="removal_stage"), primary_key=True)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result: Mapped[RemovalResult | None] = mapped_column(enum_column(RemovalResult, name="removal_result"))
    http_status: Mapped[int | None] = mapped_column(Integer)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class CustodyLog(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "custody_log"
    __table_args__ = (
        CheckConstraint(
            "(target_type = 'artifact' AND artifact_id IS NOT NULL "
            "AND manifest_incident_id IS NULL AND manifest_version IS NULL) "
            "OR (target_type = 'manifest' AND artifact_id IS NULL "
            "AND manifest_incident_id IS NOT NULL AND manifest_version IS NOT NULL)",
            name="ck_custody_log_target",
        ),
    )

    target_type: Mapped[CustodyTargetType] = mapped_column(
        enum_column(CustodyTargetType, name="custody_target_type"), nullable=False
    )
    artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evidence_artifacts.id", ondelete="CASCADE"), nullable=True
    )
    manifest_incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    manifest_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[CustodyAction] = mapped_column(enum_column(CustodyAction, name="custody_action"), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AlertRule(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    __tablename__ = "alert_rules"

    scope: Mapped[AlertScope] = mapped_column(enum_column(AlertScope, name="alert_scope"), nullable=False)
    scope_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    min_severity: Mapped[Severity] = mapped_column(
        enum_column(Severity, name="alert_min_severity"), nullable=False, default=Severity.MEDIUM
    )
    channels: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    quiet_hours: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    escalation_after: Mapped[int | None] = mapped_column(Integer)
    secondary_recipient: Mapped[str | None] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default=text("''"))
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    recipients: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    digest_severities: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, default=list, server_default=text("'{}'::text[]")
    )
    digest_interval: Mapped[DigestInterval | None] = mapped_column(
        enum_column(DigestInterval, name="alert_digest_interval"), nullable=True
    )
    timezone: Mapped[str] = mapped_column(
        Text, nullable=False, default="Asia/Kolkata", server_default=text("'Asia/Kolkata'")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class Alert(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_group_key_window_ends_at", "group_key", "window_ends_at"),)

    rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert_rules.id", ondelete="SET NULL"), nullable=True)
    incident_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)), nullable=False, default=list)
    group_key: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default=text("''"))
    vip_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("vips.id", ondelete="SET NULL"), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    severity: Mapped[Severity | None] = mapped_column(enum_column(Severity, name="alert_severity"), nullable=True)
    threat_type: Mapped[str | None] = mapped_column(Text)
    kind: Mapped[AlertKind | None] = mapped_column(enum_column(AlertKind, name="alert_kind"), nullable=True)
    window_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_update_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    digest_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AlertDelivery(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "alert_deliveries"
    __table_args__ = (
        Index("ix_alert_deliveries_status_next_attempt_at", "status", "next_attempt_at"),
        Index("ix_alert_deliveries_status_updated_at", "status", "updated_at"),
    )

    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True)
    channel: Mapped[AlertChannel] = mapped_column(enum_column(AlertChannel, name="alert_channel"), nullable=False)
    recipient: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[AlertDeliveryStatus] = mapped_column(
        enum_column(AlertDeliveryStatus, name="alert_delivery_status"),
        nullable=False,
        default=AlertDeliveryStatus.PENDING,
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kind: Mapped[AlertDeliveryKind | None] = mapped_column(
        enum_column(AlertDeliveryKind, name="alert_delivery_kind"), nullable=True
    )
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    claim_token: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    external_ref: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    rendered: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class Label(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "labels"
    __table_args__ = (
        CheckConstraint(
            "(item_id IS NOT NULL AND account_id IS NULL) OR (item_id IS NULL AND account_id IS NOT NULL)",
            name="ck_labels_subject",
        ),
    )

    item_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("items.id", ondelete="CASCADE"), nullable=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    account_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"), nullable=True)
    labeller_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    label: Mapped[LabelKind] = mapped_column(enum_column(LabelKind, name="label_kind"), nullable=False)
    value: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


SUPPRESSION_EXPIRY_DAYS = 90


class SuppressionRule(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    __tablename__ = "suppression_rules"

    scope: Mapped[SuppressionScope] = mapped_column(
        enum_column(SuppressionScope, name="suppression_scope"), nullable=False
    )
    match: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    reason: Mapped[str | None] = mapped_column(Text)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class User(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "users"
    __table_args__ = (
        Index(
            "uq_users_slack_user_id",
            "slack_user_id",
            unique=True,
            postgresql_where=text("slack_user_id IS NOT NULL"),
        ),
    )

    email: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    display_name: Mapped[str | None] = mapped_column(Text)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[UserRole] = mapped_column(
        enum_column(UserRole, name="user_role"), nullable=False, default=UserRole.VIEWER
    )
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    slack_user_id: Mapped[str | None] = mapped_column(Text)
    totp_secret: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class UserVipScope(Base):
    __tablename__ = "user_vip_scopes"

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    vip_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("vips.id", ondelete="CASCADE"), primary_key=True)
    can_reveal_sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class RefreshToken(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    __tablename__ = "refresh_tokens"
    __table_args__ = (Index("ix_refresh_tokens_user_id", "user_id"),)

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    jti: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditLog(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_at", "at"),)

    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Outbox(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "outbox"
    __table_args__ = (Index("ix_outbox_unpublished", "created_at", postgresql_where="published_at IS NULL"),)

    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SavedSearch(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    __tablename__ = "saved_searches"
    __table_args__ = (UniqueConstraint("user_id", "name"),)

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    query: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class JobRun(Base):
    __tablename__ = "job_runs"
    __table_args__ = (CheckConstraint("last_status IN ('ok', 'error', 'timeout')", name="ck_job_runs_last_status"),)

    job: Mapped[str] = mapped_column(Text, primary_key=True)
    last_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str] = mapped_column(Text, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    run_count: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ProcessedEvent(Base):
    __tablename__ = "processed_events"

    consumer: Mapped[str] = mapped_column(Text, primary_key=True)
    event_id: Mapped[str] = mapped_column(Text, primary_key=True)
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
