"""Phase 6: orchestrator run index and durable human-decision inbox.

(Full run state is checkpointed by LangGraph's checkpoint saver.)

Revision ID: 0005_phase6_orchestrator
Revises: 0004_phase5_knowledge
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_phase6_orchestrator"
down_revision: str | None = "0004_phase5_knowledge"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "orchestrator_runs",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("cancelled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_orchestrator_runs_project_id", "orchestrator_runs", ["project_id"])
    op.create_index("ix_orchestrator_runs_engagement_id", "orchestrator_runs",
                    ["engagement_id"])
    op.create_table(
        "orchestrator_inbox",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("run_id", sa.String(128),
                  sa.ForeignKey("orchestrator_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("request_id", sa.String(128), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(128), nullable=False),
        sa.Column("payload_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_orchestrator_inbox_run_id", "orchestrator_inbox", ["run_id"])
    op.create_index("ix_orchestrator_inbox_request_id", "orchestrator_inbox", ["request_id"])


def downgrade() -> None:
    op.drop_table("orchestrator_inbox")
    op.drop_table("orchestrator_runs")
