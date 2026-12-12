"""Track failed official profile embedding attempts for the sweep cap.

``official_accounts.embedding_failures`` counts consecutive failed
official embedding jobs (reset on full success) and
``embedding_last_attempt_at`` records the last failure. The config
sweep stops enqueueing official jobs at 3 failures so a permanently
unfetchable official avatar cannot loop hourly forever.

Revision ID: 0014_official_embedding_failures
Revises: 0013_impersonation_scoring
Create Date: 2026-12-12

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0014_official_embedding_failures"
down_revision = "0013_impersonation_scoring"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "official_accounts",
        sa.Column("embedding_failures", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "official_accounts",
        sa.Column("embedding_last_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("official_accounts", "embedding_last_attempt_at")
    op.drop_column("official_accounts", "embedding_failures")
