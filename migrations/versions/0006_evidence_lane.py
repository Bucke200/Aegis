"""Add the evidence capture and source-removal tables.

Revision ID: 0006_evidence_lane
Revises: 0005_job_runs
Create Date: 2026-10-13

The file number is a placeholder: the merge order assigns the final number
(docs/orchestration-plan.md section 3.5).

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_evidence_lane"
down_revision = "0005_job_runs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_captures",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("request_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("trigger", sa.VARCHAR(length=32), nullable=False),
        sa.Column("status", sa.VARCHAR(length=32), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("manifest_version", sa.Integer(), nullable=True),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "trigger IN ('created', 'rescored', 'item_attached', 'recapture')",
            name="capture_trigger",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'partial', 'failed')",
            name="capture_status",
        ),
    )
    op.execute(
        "CREATE INDEX ix_evidence_captures_incident_requested "
        "ON evidence_captures (incident_id, requested_at DESC)"
    )
    op.create_table(
        "source_removal_checks",
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("stage", sa.VARCHAR(length=32), primary_key=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result", sa.VARCHAR(length=32), nullable=True),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.CheckConstraint("stage IN ('1h', '24h', '7d')", name="removal_stage"),
        sa.CheckConstraint("result IN ('present', 'removed', 'unknown')", name="removal_result"),
    )
    op.create_index(
        "uq_evidence_artifacts_incident_kind_sha256",
        "evidence_artifacts",
        ["incident_id", "kind", "sha256"],
        unique=True,
    )
    op.drop_constraint("incident_event_type", "incident_events", type_="check")
    op.create_check_constraint(
        "incident_event_type",
        "incident_events",
        "event_type IN ('status_change', 'assign', 'note', 'severity_override', 'rescore', "
        "'item_attached', 'merged_into', 'campaign_linked', 'capture_completed', "
        "'capture_failed', 'source_removed')",
    )


def downgrade() -> None:
    op.drop_constraint("incident_event_type", "incident_events", type_="check")
    op.create_check_constraint(
        "incident_event_type",
        "incident_events",
        "event_type IN ('status_change', 'assign', 'note', 'severity_override', 'rescore', "
        "'item_attached', 'merged_into', 'campaign_linked')",
    )
    op.drop_index("uq_evidence_artifacts_incident_kind_sha256", table_name="evidence_artifacts")
    op.drop_table("source_removal_checks")
    op.drop_index("ix_evidence_captures_incident_requested", table_name="evidence_captures")
    op.drop_table("evidence_captures")
