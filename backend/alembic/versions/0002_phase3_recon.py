"""Phase 3: recon observations, evidence index and evidence blobs.

Revision ID: 0002_phase3_recon
Revises: 0001_initial_phase2
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_phase3_recon"
down_revision: str | None = "0001_initial_phase2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "recon_observations",
        sa.Column("id", sa.String(length=128), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(length=128),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("engagement_id", sa.String(length=128), nullable=False),
        sa.Column("module", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column("origin", sa.String(length=64), nullable=False),
        sa.Column("scope_status", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("record_digest", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_recon_observations_project_id", "recon_observations", ["project_id"])
    op.create_index(
        "ix_recon_observations_engagement_id", "recon_observations", ["engagement_id"]
    )
    op.create_index("ix_recon_observations_module", "recon_observations", ["module"])
    op.create_index("ix_recon_observations_scope_status", "recon_observations", ["scope_status"])

    op.create_table(
        "evidence_items",
        sa.Column("id", sa.String(length=128), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(length=128),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("engagement_id", sa.String(length=128), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_evidence_items_project_id", "evidence_items", ["project_id"])
    op.create_index("ix_evidence_items_engagement_id", "evidence_items", ["engagement_id"])

    op.create_table(
        "evidence_blobs",
        sa.Column("key", sa.String(length=256), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(length=128),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_evidence_blobs_project_id", "evidence_blobs", ["project_id"])


def downgrade() -> None:
    op.drop_table("evidence_blobs")
    op.drop_table("evidence_items")
    op.drop_table("recon_observations")
