"""add audit_events table

The ORM model (storage/db/models.py::AuditEvent, __tablename__ "audit_events")
is used throughout the scan pipeline (planner task-skip logging, auth-failure
logging, dispatcher policy decisions) but no prior migration ever created this
table — only the unrelated `org_audit_events` table (added in
20260529010000_add_org_audit_events.py) exists. Any write to AuditEvent against
a real database fails with `relation "audit_events" does not exist`. Discovered
by running a scan end-to-end against a freshly migrated database.

Revision ID: 20260529030000
Revises: 20260529020000
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260529030000"
down_revision = "20260529020000"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(), nullable=False),
        sa.Column("entity_id", sa.String(), nullable=True),
        sa.Column("policy_decision", sa.String(), nullable=True),
        sa.Column("actor", sa.String(length=255), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_events_scan_id", "audit_events", ["scan_id"], unique=False)
    op.create_index("ix_audit_events_created_at", "audit_events", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_audit_events_created_at", table_name="audit_events")
    op.drop_index("ix_audit_events_scan_id", table_name="audit_events")
    op.drop_table("audit_events")
