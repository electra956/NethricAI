"""Phase 7: candidate findings, verification reports, audit decisions, findings.

Revision ID: 0006_phase7_findings
Revises: 0005_phase6_orchestrator
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_phase7_findings"
down_revision: str | None = "0005_phase6_orchestrator"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "candidate_findings",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False, unique=True),
        sa.Column("state", sa.String(32), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    for col in ("project_id", "engagement_id", "state"):
        op.create_index(f"ix_candidate_findings_{col}", "candidate_findings", [col])
    for table in ("verification_reports", "finding_audit_decisions"):
        cols = [
            sa.Column("id", sa.String(128), primary_key=True),
            sa.Column("candidate_id", sa.String(128),
                      sa.ForeignKey("candidate_findings.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("project_id", sa.String(128), nullable=False),
            sa.Column("record_json", sa.JSON(), nullable=False),
        ]
        if table == "finding_audit_decisions":
            cols.append(sa.Column("digest", sa.String(64), nullable=False))
        cols.append(sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
        op.create_table(table, *cols)
        op.create_index(f"ix_{table}_candidate_id", table, ["candidate_id"])
        op.create_index(f"ix_{table}_project_id", table, ["project_id"])
    op.create_table(
        "findings",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("candidate_id", sa.String(128),
                  sa.ForeignKey("candidate_findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for col in ("candidate_id", "project_id", "engagement_id"):
        op.create_index(f"ix_findings_{col}", "findings", [col])


def downgrade() -> None:
    for table in ("findings", "finding_audit_decisions", "verification_reports",
                  "candidate_findings"):
        op.drop_table(table)
