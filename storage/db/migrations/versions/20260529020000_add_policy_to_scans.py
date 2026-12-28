"""add policy column to scans

The ORM model (storage/db/models.py::Scan.policy) declares a JSONB `policy`
column, but no prior migration created it. Any insert into `scans` that goes
through the real SQLAlchemy model (i.e. not a mocked session) fails with
`column "policy" of relation "scans" does not exist`. Discovered by running
the scan-create path against a freshly migrated database.

Revision ID: 20260529020000
Revises: 20260529010000
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260529020000"
down_revision = "20260529010000"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("policy", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scans", "policy")
