"""Admit the avatar evidence kind.

Downgrade deletes avatar artifact rows, which cascades to custody_log rows
referencing them, before the old check constraint is restored; manifest files
keep dangling references to the deleted artifacts while the underlying
objects remain under governance retention.

Revision ID: 0011_evidence_avatar_kind
Revises: 0010_alert_delivery_bundle
Create Date: 2026-12-11

"""

from __future__ import annotations

from alembic import op

revision = "0011_evidence_avatar_kind"
down_revision = "0010_alert_delivery_bundle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("evidence_kind", "evidence_artifacts", type_="check")
    op.create_check_constraint(
        "evidence_kind",
        "evidence_artifacts",
        "kind IN ('raw', 'screenshot', 'html', 'media', 'account_snapshot', 'avatar')",
    )


def downgrade() -> None:
    op.execute("DELETE FROM evidence_artifacts WHERE kind = 'avatar'")
    op.drop_constraint("evidence_kind", "evidence_artifacts", type_="check")
    op.create_check_constraint(
        "evidence_kind",
        "evidence_artifacts",
        "kind IN ('raw', 'screenshot', 'html', 'media', 'account_snapshot')",
    )
