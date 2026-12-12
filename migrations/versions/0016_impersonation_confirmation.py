"""Add impersonation confirmation columns to incidents.

Revision ID: 0016_impersonation_confirmation
Revises: 0015_account_incident_links
Create Date: 2026-12-12

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0016_impersonation_confirmation"
down_revision = "0015_account_incident_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("impersonation_confirmed_by", sa.Uuid(), nullable=True))
    op.add_column(
        "incidents",
        sa.Column("impersonation_confirmed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_incidents_impersonation_confirmed_by",
        "incidents",
        "users",
        ["impersonation_confirmed_by"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_incidents_impersonation_confirmed_by", "incidents", type_="foreignkey")
    op.drop_column("incidents", "impersonation_confirmed_at")
    op.drop_column("incidents", "impersonation_confirmed_by")
