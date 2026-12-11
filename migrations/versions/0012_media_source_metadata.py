"""Add stored-media provenance columns.

``mime_type``, ``size_bytes``, and ``source_url`` are populated only for
clean, stored media rows; skipped downloads (oversize, wrong type, infected)
never create a row.

Revision ID: 0012_media_source_metadata
Revises: 0011_evidence_avatar_kind
Create Date: 2026-12-11

"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0012_media_source_metadata"
down_revision = "0011_evidence_avatar_kind"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("media", sa.Column("mime_type", sa.Text(), nullable=True))
    op.add_column("media", sa.Column("size_bytes", sa.BigInteger(), nullable=True))
    op.add_column("media", sa.Column("source_url", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("media", "source_url")
    op.drop_column("media", "size_bytes")
    op.drop_column("media", "mime_type")
