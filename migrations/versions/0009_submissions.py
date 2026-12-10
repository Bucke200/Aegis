"""Add manual URL submissions.

Revision ID: 0009_submissions
Revises: 0008_alerting
Create Date: 2026-12-10

The file number is a placeholder: the merge order assigns the final number
(docs/orchestration-plan.md section 3.5).

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0009_submissions"
down_revision = "0008_alerting"
branch_labels = None
depends_on = None

KIND_VALUES = ("post", "profile", "unknown")
STATUS_VALUES = ("queued", "fetched", "published", "needs_text", "failed")


def _check(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(value) for value in values)})"


def upgrade() -> None:
    op.create_table(
        "submissions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("normalized_url", sa.Text(), nullable=False),
        sa.Column("kind", sa.VARCHAR(length=32), nullable=False),
        sa.Column(
            "submitted_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "vip_id",
            sa.Uuid(),
            sa.ForeignKey("vips.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("analyst_text", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.VARCHAR(length=32),
            nullable=False,
            server_default=sa.text("'queued'"),
        ),
        sa.Column("extractor", sa.VARCHAR(length=64), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("item_dedup_key", sa.Text(), nullable=True),
        sa.Column(
            "account_id",
            sa.Uuid(),
            sa.ForeignKey("accounts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(_check("kind", KIND_VALUES), name="ck_submissions_kind"),
        sa.CheckConstraint(_check("status", STATUS_VALUES), name="ck_submissions_status"),
    )
    op.execute("CREATE INDEX ix_submissions_submitted_by_created_at ON submissions (submitted_by, created_at DESC)")
    op.create_index("ix_submissions_item_dedup_key", "submissions", ["item_dedup_key"])
    op.create_index("ix_submissions_status", "submissions", ["status"])


def downgrade() -> None:
    op.drop_index("ix_submissions_status", table_name="submissions")
    op.drop_index("ix_submissions_item_dedup_key", table_name="submissions")
    op.drop_index("ix_submissions_submitted_by_created_at", table_name="submissions")
    op.drop_table("submissions")
