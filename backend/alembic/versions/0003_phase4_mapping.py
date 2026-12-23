"""Phase 4: analyst mapping corrections and coverage records/history.

Revision ID: 0003_phase4_mapping
Revises: 0002_phase3_recon
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_phase4_mapping"
down_revision: str | None = "0002_phase3_recon"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _project_fk() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "project_id", sa.String(length=128),
        sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False,
    )


def upgrade() -> None:
    op.create_table(
        "mapping_corrections",
        sa.Column("id", sa.String(length=128), primary_key=True),
        _project_fk(),
        sa.Column("engagement_id", sa.String(length=128), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_mapping_corrections_project_id", "mapping_corrections", ["project_id"])
    op.create_index(
        "ix_mapping_corrections_engagement_id", "mapping_corrections", ["engagement_id"]
    )
    op.create_table(
        "coverage_records",
        sa.Column("pk", sa.String(length=512), primary_key=True),
        _project_fk(),
        sa.Column("engagement_id", sa.String(length=128), nullable=False),
        sa.Column("feature_id", sa.String(length=128), nullable=False),
        sa.Column("test_case_id", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "engagement_id", "feature_id", "test_case_id",
                            name="uq_coverage_pair"),
    )
    op.create_index("ix_coverage_records_project_id", "coverage_records", ["project_id"])
    op.create_index("ix_coverage_records_engagement_id", "coverage_records", ["engagement_id"])
    op.create_table(
        "coverage_events",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("pair_pk", sa.String(length=512), nullable=False),
        _project_fk(),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_coverage_events_pair_pk", "coverage_events", ["pair_pk"])
    op.create_index("ix_coverage_events_project_id", "coverage_events", ["project_id"])


def downgrade() -> None:
    op.drop_table("coverage_events")
    op.drop_table("coverage_records")
    op.drop_table("mapping_corrections")
