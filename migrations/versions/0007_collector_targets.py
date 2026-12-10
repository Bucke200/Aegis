"""Add collector targets and VIP official domains.

Revision ID: 0007_collector_targets
Revises: 0006_evidence_lane
Create Date: 2026-10-13

The file number is a placeholder: the merge order assigns the final number
(docs/orchestration-plan.md section 3.5).

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0007_collector_targets"
down_revision = "0006_evidence_lane"
branch_labels = None
depends_on = None

SOURCE_VALUES = (
    "replay",
    "manual",
    "telegram",
    "github",
    "x",
    "facebook",
    "instagram",
    "youtube",
    "discord",
    "pastebin",
)


def upgrade() -> None:
    source_check = ", ".join(f"'{value}'" for value in SOURCE_VALUES)
    op.create_table(
        "collector_targets",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source", sa.VARCHAR(length=32), nullable=False),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("kind", sa.VARCHAR(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "added_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(f"source IN ({source_check})", name="ck_collector_targets_source"),
        sa.UniqueConstraint("source", "target", name="uq_collector_targets_source_target"),
    )
    op.create_index("ix_collector_targets_source_enabled", "collector_targets", ["source", "enabled"])
    op.create_table(
        "vip_domains",
        sa.Column(
            "vip_id",
            sa.Uuid(),
            sa.ForeignKey("vips.id", ondelete="CASCADE"),
            nullable=False,
            primary_key=True,
        ),
        sa.Column("domain", sa.Text(), nullable=False, primary_key=True),
    )


def downgrade() -> None:
    op.drop_table("vip_domains")
    op.drop_index("ix_collector_targets_source_enabled", table_name="collector_targets")
    op.drop_table("collector_targets")
