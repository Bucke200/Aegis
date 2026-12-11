"""Allow digest bundle deliveries without a single alert.

Downgrade is lossy for bundle history: rows with a NULL ``alert_id`` are
deleted before ``alert_id`` is made NOT NULL again, so digest bundle
deliveries recorded while this migration was applied do not survive a
downgrade. That loss is accepted before release, while bundle deliveries
exist only as unmerged WP-05 history.

Revision ID: 0010_alert_delivery_bundle
Revises: 0009_submissions
Create Date: 2026-12-11

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0010_alert_delivery_bundle"
down_revision = "0009_submissions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("alert_deliveries", "alert_id", existing_type=sa.Uuid(), nullable=True)
    op.add_column(
        "alerts",
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
    )
    op.add_column(
        "alert_deliveries",
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.add_column(
        "alert_deliveries",
        sa.Column("claim_token", sa.Uuid(), nullable=True),
    )
    op.create_index(
        "ix_alert_deliveries_status_next_attempt_at",
        "alert_deliveries",
        ["status", "next_attempt_at"],
    )
    op.create_index(
        "ix_alert_deliveries_status_updated_at",
        "alert_deliveries",
        ["status", "updated_at"],
    )
    op.drop_constraint("alert_delivery_status", "alert_deliveries", type_="check")
    op.create_check_constraint(
        "alert_delivery_status",
        "alert_deliveries",
        "status IN ('pending', 'sending', 'sent', 'failed', 'acknowledged')",
    )
    op.create_index(
        "uq_users_slack_user_id",
        "users",
        ["slack_user_id"],
        unique=True,
        postgresql_where=sa.text("slack_user_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_users_slack_user_id", table_name="users")
    op.drop_index("ix_alert_deliveries_status_updated_at", table_name="alert_deliveries")
    op.drop_index("ix_alert_deliveries_status_next_attempt_at", table_name="alert_deliveries")
    op.execute("DELETE FROM alert_deliveries WHERE alert_id IS NULL")
    op.execute("UPDATE alert_deliveries SET status = 'pending' WHERE status = 'sending'")
    op.drop_constraint("alert_delivery_status", "alert_deliveries", type_="check")
    op.create_check_constraint(
        "alert_delivery_status",
        "alert_deliveries",
        "status IN ('pending', 'sent', 'failed', 'acknowledged')",
    )
    op.drop_column("alert_deliveries", "updated_at")
    op.drop_column("alert_deliveries", "claim_token")
    op.drop_column("alerts", "user_id")
    op.alter_column("alert_deliveries", "alert_id", existing_type=sa.Uuid(), nullable=False)
