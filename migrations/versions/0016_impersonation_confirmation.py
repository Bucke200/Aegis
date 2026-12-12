"""Add impersonation confirmation columns to incidents.

Downgrade drops the confirmation columns, losing the confirmer and
timestamp recorded on every incident (``incident.impersonation_confirmed``
audit rows remain, but the incident-to-confirmer linkage is lost). This
data loss is acceptable pre-release, the same pattern as the 0015 note.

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
