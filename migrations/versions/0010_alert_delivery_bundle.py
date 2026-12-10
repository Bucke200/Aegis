"""Allow digest bundle deliveries without a single alert.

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


def downgrade() -> None:
    op.execute("DELETE FROM alert_deliveries WHERE alert_id IS NULL")
    op.alter_column("alert_deliveries", "alert_id", existing_type=sa.Uuid(), nullable=False)
