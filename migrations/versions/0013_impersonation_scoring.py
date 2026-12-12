"""Add per-VIP impersonation threshold and profile scoring columns.

``vips.impersonation_threshold`` is the per-VIP final-score threshold
(default 0.70). ``accounts.avatar_url`` carries the platform avatar URL the
normalizer previously dropped, so the media worker can download suspect
avatars through the safe fetcher. ``account_vip_scores.pending_since``
records when a row entered ``pending_embeddings`` so the 10-minute partial
timeout can be queried.

Revision ID: 0013_impersonation_scoring
Revises: 0012_media_source_metadata
Create Date: 2026-12-12

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0013_impersonation_scoring"
down_revision = "0012_media_source_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "vips",
        sa.Column("impersonation_threshold", sa.Float(), nullable=False, server_default="0.70"),
    )
    op.add_column("accounts", sa.Column("avatar_url", sa.Text(), nullable=True))
    op.add_column("account_vip_scores", sa.Column("pending_since", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("account_vip_scores", "pending_since")
    op.drop_column("accounts", "avatar_url")
    op.drop_column("vips", "impersonation_threshold")
