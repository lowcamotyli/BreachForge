"""add attack_tasks replan/parent columns

AttackTask gained parent_task_id, parent_probe_id and replan_reason (used by
the planner's follow-up/replan flow, e.g. session_misuse probes spawned from
an earlier attack task) without a migration ever adding them — found via a
live scan against crAPI that reached the planner's commit() for the first
time and failed with "column parent_task_id of relation attack_tasks does
not exist".

Revision ID: 20260529040000
Revises: 20260529030000
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260529040000"
down_revision = "20260529030000"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "attack_tasks",
        sa.Column("parent_task_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "attack_tasks",
        sa.Column("parent_probe_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "attack_tasks",
        sa.Column("replan_reason", sa.String(length=64), nullable=True),
    )
    op.create_foreign_key(
        "attack_tasks_parent_task_id_fkey",
        "attack_tasks",
        "attack_tasks",
        ["parent_task_id"],
        ["id"],
    )
    op.create_foreign_key(
        "attack_tasks_parent_probe_id_fkey",
        "attack_tasks",
        "raw_probes",
        ["parent_probe_id"],
        ["id"],
    )


def downgrade() -> None:
    op.drop_constraint("attack_tasks_parent_probe_id_fkey", "attack_tasks", type_="foreignkey")
    op.drop_constraint("attack_tasks_parent_task_id_fkey", "attack_tasks", type_="foreignkey")
    op.drop_column("attack_tasks", "replan_reason")
    op.drop_column("attack_tasks", "parent_probe_id")
    op.drop_column("attack_tasks", "parent_task_id")
