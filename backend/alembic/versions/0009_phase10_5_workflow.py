"""Phase 10.5: workflow visualization events and orchestrator pause flag.

Revision ID: 0009_phase10_5_workflow
Revises: 0008_phase9_hardening
Create Date: 2026-12-24
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_phase10_5_workflow"
down_revision: str | None = "0008_phase9_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("orchestrator_runs") as batch:
        batch.add_column(sa.Column("paused", sa.Boolean(), nullable=False,
                                   server_default=sa.false()))
    op.create_table(
        "workflow_events",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("event_id", sa.String(64), nullable=False, unique=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("assessment_id", sa.String(128), nullable=False),
        sa.Column("correlation_id", sa.String(160), nullable=True),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("task_id", sa.String(200), nullable=True),
        sa.Column("kind", sa.String(64), nullable=False),
        sa.Column("prev_status", sa.String(32), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("label", sa.String(80), nullable=False),
        sa.Column("summary", sa.String(400), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("error", sa.String(300), nullable=True),
        sa.Column("feedback", sa.String(32), nullable=True),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("audit_seq", sa.Integer(), nullable=True),
    )
    op.create_index("ix_workflow_events_project_id", "workflow_events", ["project_id"])
    op.create_index("ix_workflow_events_assessment_id", "workflow_events", ["assessment_id"])
    op.create_index("ix_workflow_events_correlation_id", "workflow_events",
                    ["correlation_id"])


def downgrade() -> None:
    op.drop_index("ix_workflow_events_correlation_id", table_name="workflow_events")
    op.drop_index("ix_workflow_events_assessment_id", table_name="workflow_events")
    op.drop_index("ix_workflow_events_project_id", table_name="workflow_events")
    op.drop_table("workflow_events")
    with op.batch_alter_table("orchestrator_runs") as batch:
        batch.drop_column("paused")
