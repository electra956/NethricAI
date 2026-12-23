"""Phase 5: Knowledge Hub, knowledge graph, agent assignments and reviewed memory.

Revision ID: 0004_phase5_knowledge
Revises: 0003_phase4_mapping
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from secassess.storage.vector import EmbeddingVector

revision: str = "0004_phase5_knowledge"
down_revision: str | None = "0003_phase4_mapping"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.create_table(
        "knowledge_collections",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=True),
        sa.Column("owner_id", sa.String(128), nullable=False),
        sa.Column("visibility", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for col in ("project_id", "owner_id", "visibility"):
        op.create_index(f"ix_knowledge_collections_{col}", "knowledge_collections", [col])
    op.create_table(
        "knowledge_documents",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("collection_id", sa.String(128),
                  sa.ForeignKey("knowledge_collections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", sa.String(128), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("text_sha256", sa.String(64), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    for col in ("collection_id", "project_id", "status", "sha256", "text_sha256"):
        op.create_index(f"ix_knowledge_documents_{col}", "knowledge_documents", [col])
    op.create_table(
        "knowledge_chunks",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("document_id", sa.String(128),
                  sa.ForeignKey("knowledge_documents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("collection_id", sa.String(128), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("embedding_model", sa.String(200), nullable=False),
        sa.Column("embedding", EmbeddingVector(), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
    )
    for col in ("document_id", "collection_id", "embedding_model"):
        op.create_index(f"ix_knowledge_chunks_{col}", "knowledge_chunks", [col])
    op.create_table(
        "knowledge_blobs",
        sa.Column("document_id", sa.String(128),
                  sa.ForeignKey("knowledge_documents.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
    )
    op.create_table(
        "knowledge_jobs",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("document_id", sa.String(128), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_knowledge_jobs_document_id", "knowledge_jobs", ["document_id"])
    op.create_table(
        "agent_knowledge_assignments",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("collection_id", sa.String(128),
                  sa.ForeignKey("knowledge_collections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("assigned_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("agent_id", "collection_id", "project_id",
                            name="uq_agent_collection"),
    )
    op.create_index("ix_agent_knowledge_assignments_agent_id",
                    "agent_knowledge_assignments", ["agent_id"])
    op.create_index("ix_agent_knowledge_assignments_project_id",
                    "agent_knowledge_assignments", ["project_id"])
    op.create_table(
        "kg_nodes",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("scope", sa.String(200), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
    )
    op.create_index("ix_kg_nodes_kind", "kg_nodes", ["kind"])
    op.create_index("ix_kg_nodes_scope", "kg_nodes", ["scope"])
    op.create_table(
        "kg_edges",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("target", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("scope", sa.String(200), nullable=False),
        sa.Column("evidence_chunk_id", sa.String(128), nullable=True),
        sa.Column("record_json", sa.JSON(), nullable=False),
    )
    for col in ("source", "target", "status", "scope", "evidence_chunk_id"):
        op.create_index(f"ix_kg_edges_{col}", "kg_edges", [col])
    op.create_table(
        "memory_items",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("lineage_id", sa.String(128), nullable=False),
        sa.Column("project_id", sa.String(128),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("author_id", sa.String(128), nullable=False),
        sa.Column("record_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for col in ("lineage_id", "project_id", "status", "author_id"):
        op.create_index(f"ix_memory_items_{col}", "memory_items", [col])


def downgrade() -> None:
    for table in ("memory_items", "kg_edges", "kg_nodes", "agent_knowledge_assignments",
                  "knowledge_jobs", "knowledge_blobs", "knowledge_chunks",
                  "knowledge_documents", "knowledge_collections"):
        op.drop_table(table)
