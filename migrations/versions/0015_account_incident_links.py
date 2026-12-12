"""Add the account-incident predecessor link and event type.

``incidents.predecessor_id`` links a new account incident to the earlier
Resolved account incident for the same (account, VIP) when fresh
impersonation evidence reopens the pair. ``merged_into_id`` cannot carry
this link (its check constraint forbids it on account rows), so the new
column is the queryable link and a ``predecessor`` incident event records
it on the timeline. ``incident_event_type`` is backed by a VARCHAR plus
CHECK constraint, so the new value is a constraint drop/recreate rather
than an ALTER TYPE. Downgrade recreates that constraint without
``predecessor`` and therefore fails while any ``predecessor`` event rows
exist: delete those rows first (or downgrade against an empty database).
This is the same accepted pattern as migration 0006.

Revision ID: 0015_account_incident_links
Revises: 0014_official_embedding_failures
Create Date: 2026-12-12

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0015_account_incident_links"
down_revision = "0014_official_embedding_failures"
branch_labels = None
depends_on = None

EVENT_TYPES_WITH_PREDECESSOR = (
    "event_type IN ('status_change', 'assign', 'note', 'severity_override', 'rescore', "
    "'item_attached', 'merged_into', 'campaign_linked', 'capture_completed', "
    "'capture_failed', 'source_removed', 'predecessor')"
)
EVENT_TYPES_WITHOUT_PREDECESSOR = (
    "event_type IN ('status_change', 'assign', 'note', 'severity_override', 'rescore', "
    "'item_attached', 'merged_into', 'campaign_linked', 'capture_completed', "
    "'capture_failed', 'source_removed')"
)


def upgrade() -> None:
    op.add_column("incidents", sa.Column("predecessor_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_incidents_predecessor_id",
        "incidents",
        "incidents",
        ["predecessor_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.drop_constraint("incident_event_type", "incident_events", type_="check")
    op.create_check_constraint("incident_event_type", "incident_events", EVENT_TYPES_WITH_PREDECESSOR)


def downgrade() -> None:
    op.drop_constraint("incident_event_type", "incident_events", type_="check")
    op.create_check_constraint("incident_event_type", "incident_events", EVENT_TYPES_WITHOUT_PREDECESSOR)
    op.drop_constraint("fk_incidents_predecessor_id", "incidents", type_="foreignkey")
    op.drop_column("incidents", "predecessor_id")
