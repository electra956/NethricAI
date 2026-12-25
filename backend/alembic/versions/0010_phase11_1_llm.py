"""Phase 11.1: per-agent model assignments and sanitized LLM call records.

Revision ID: 0010_phase11_1_llm
Revises: 0009_phase10_5_workflow
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_phase11_1_llm"
down_revision: str | None = "0009_phase10_5_workflow"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_model_assignments",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("config_id", sa.String(128),
                  sa.ForeignKey("model_configs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("updated_by", sa.String(128), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "agent_id", name="uq_agent_model_assignment"),
    )
    op.create_index("ix_agent_model_assignments_project_id", "agent_model_assignments",
                    ["project_id"])
    op.create_table(
        "llm_calls",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=True),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("config_id", sa.String(128), nullable=True),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("model", sa.String(200), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("error_kind", sa.String(64), nullable=True),
        sa.Column("output_status", sa.String(32), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False),
        sa.Column("completion_tokens", sa.Integer(), nullable=False),
        sa.Column("correlation_id", sa.String(160), nullable=True),
    )
    op.create_index("ix_llm_calls_project_id", "llm_calls", ["project_id"])
    op.create_index("ix_llm_calls_engagement_id", "llm_calls", ["engagement_id"])
    op.create_index("ix_llm_calls_config_id", "llm_calls", ["config_id"])


def downgrade() -> None:
    op.drop_index("ix_llm_calls_config_id", table_name="llm_calls")
    op.drop_index("ix_llm_calls_engagement_id", table_name="llm_calls")
    op.drop_index("ix_llm_calls_project_id", table_name="llm_calls")
    op.drop_table("llm_calls")
    op.drop_index("ix_agent_model_assignments_project_id", table_name="agent_model_assignments")
    op.drop_table("agent_model_assignments")
