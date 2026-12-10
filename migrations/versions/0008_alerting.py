"""Add alerting rules, grouping, deliveries, and processed events.

Revision ID: 0008_alerting
Revises: 0007_collector_targets
Create Date: 2026-12-10

The file number is a placeholder: the merge order assigns the final number
(docs/orchestration-plan.md section 3.5).

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0008_alerting"
down_revision = "0007_collector_targets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alert_rules", sa.Column("name", sa.Text(), nullable=False, server_default=sa.text("''")))
    op.add_column("alert_rules", sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column(
        "alert_rules",
        sa.Column("recipients", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
    )
    op.add_column(
        "alert_rules",
        sa.Column("digest_severities", sa.ARRAY(sa.Text()), nullable=False, server_default=sa.text("'{}'::text[]")),
    )
    op.add_column("alert_rules", sa.Column("digest_interval", sa.VARCHAR(length=32), nullable=True))
    op.create_check_constraint(
        "alert_digest_interval",
        "alert_rules",
        "digest_interval IN ('hourly', 'daily')",
    )
    op.add_column(
        "alert_rules",
        sa.Column("timezone", sa.Text(), nullable=False, server_default=sa.text("'Asia/Kolkata'")),
    )
    op.add_column(
        "alert_rules",
        sa.Column(
            "created_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )

    op.add_column("alerts", sa.Column("group_key", sa.Text(), nullable=False, server_default=sa.text("''")))
    op.add_column(
        "alerts",
        sa.Column("vip_id", sa.Uuid(), sa.ForeignKey("vips.id", ondelete="SET NULL"), nullable=True),
    )
    op.add_column("alerts", sa.Column("severity", sa.VARCHAR(length=32), nullable=True))
    op.create_check_constraint(
        "alert_severity",
        "alerts",
        "severity IN ('low', 'medium', 'high', 'critical')",
    )
    op.add_column("alerts", sa.Column("threat_type", sa.Text(), nullable=True))
    op.add_column("alerts", sa.Column("kind", sa.VARCHAR(length=32), nullable=True))
    op.create_check_constraint(
        "alert_kind",
        "alerts",
        "kind IN ('immediate', 'digest', 'escalation', 'assignment')",
    )
    op.add_column("alerts", sa.Column("window_ends_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("last_update_sent_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "alerts",
        sa.Column(
            "acknowledged_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column("alerts", sa.Column("escalated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("digest_sent_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_alerts_group_key_window_ends_at", "alerts", ["group_key", "window_ends_at"])

    op.add_column("alert_deliveries", sa.Column("kind", sa.VARCHAR(length=32), nullable=True))
    op.create_check_constraint(
        "alert_delivery_kind",
        "alert_deliveries",
        "kind IN ('initial', 'update', 'escalation', 'digest', 'assignment')",
    )
    op.add_column("alert_deliveries", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alert_deliveries", sa.Column("external_ref", JSONB(), nullable=True))
    op.add_column("alert_deliveries", sa.Column("rendered", JSONB(), nullable=True))

    op.add_column("users", sa.Column("slack_user_id", sa.Text(), nullable=True))

    op.create_table(
        "processed_events",
        sa.Column("consumer", sa.Text(), primary_key=True),
        sa.Column("event_id", sa.Text(), primary_key=True),
        sa.Column("processed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("processed_events")
    op.drop_column("users", "slack_user_id")
    op.drop_column("alert_deliveries", "rendered")
    op.drop_column("alert_deliveries", "external_ref")
    op.drop_column("alert_deliveries", "next_attempt_at")
    op.drop_column("alert_deliveries", "kind")
    op.drop_index("ix_alerts_group_key_window_ends_at", table_name="alerts")
    op.drop_column("alerts", "digest_sent_at")
    op.drop_column("alerts", "escalated_at")
    op.drop_column("alerts", "acknowledged_by")
    op.drop_column("alerts", "acknowledged_at")
    op.drop_column("alerts", "last_update_sent_at")
    op.drop_column("alerts", "window_ends_at")
    op.drop_column("alerts", "kind")
    op.drop_column("alerts", "threat_type")
    op.drop_column("alerts", "severity")
    op.drop_column("alerts", "vip_id")
    op.drop_column("alerts", "group_key")
    op.drop_column("alert_rules", "created_by")
    op.drop_column("alert_rules", "timezone")
    op.drop_column("alert_rules", "digest_interval")
    op.drop_column("alert_rules", "digest_severities")
    op.drop_column("alert_rules", "recipients")
    op.drop_column("alert_rules", "enabled")
    op.drop_column("alert_rules", "name")
