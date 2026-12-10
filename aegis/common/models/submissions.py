"""Manual URL submissions recorded before fetch and pipeline routing."""

from __future__ import annotations

import uuid

from sqlalchemy import CheckConstraint, Enum, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from aegis.common.db import Base
from aegis.common.models.base import UpdatedAtMixin, UUIDPrimaryKeyMixin
from aegis.common.models.enums import SubmissionKind, SubmissionStatus


def _submission_enum(enum_cls: type[SubmissionKind] | type[SubmissionStatus]) -> Enum:
    return Enum(
        enum_cls,
        native_enum=False,
        length=32,
        create_constraint=False,
        validate_strings=True,
        values_callable=lambda cls: [member.value for member in cls],
    )


class Submission(Base, UUIDPrimaryKeyMixin, UpdatedAtMixin):
    __tablename__ = "submissions"
    __table_args__ = (
        CheckConstraint(
            f"kind IN ({', '.join(repr(kind.value) for kind in SubmissionKind)})",
            name="ck_submissions_kind",
        ),
        CheckConstraint(
            f"status IN ({', '.join(repr(status.value) for status in SubmissionStatus)})",
            name="ck_submissions_status",
        ),
        Index(
            "ix_submissions_submitted_by_created_at",
            "submitted_by",
            text("created_at DESC"),
        ),
        Index("ix_submissions_item_dedup_key", "item_dedup_key"),
        Index("ix_submissions_status", "status"),
    )

    url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[SubmissionKind] = mapped_column(_submission_enum(SubmissionKind), nullable=False)
    submitted_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    vip_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("vips.id", ondelete="SET NULL"), nullable=True)
    note: Mapped[str | None] = mapped_column(Text)
    analyst_text: Mapped[str | None] = mapped_column(Text)
    status: Mapped[SubmissionStatus] = mapped_column(
        _submission_enum(SubmissionStatus), nullable=False, default=SubmissionStatus.QUEUED
    )
    extractor: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(Text)
    item_dedup_key: Mapped[str | None] = mapped_column(Text)
    account_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("accounts.id", ondelete="SET NULL"), nullable=True)
