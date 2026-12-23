"""Knowledge Hub, security knowledge graph and reviewed cross-run memory contracts.

Trust rules encoded here:
* Retrieved knowledge is always untrusted data (``trust="untrusted"``). No contract has a
  field that grants tools, capabilities or authority, and unknown fields are rejected, so a
  document's metadata cannot smuggle one in.
* Only APPROVED documents in ACTIVE collections are retrievable; revocation is immediate.
* Knowledge-graph edges extracted from documents start as CANDIDATE and are excluded from
  retrieval until a human reviews them.
* Memory is project-scoped, private by default, versioned, revocable and reviewed; recalled
  historical findings are hypotheses that need *current* evidence.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field

from .common import FrozenModel, Identifier, Sha256Hex


class SourceType(StrEnum):
    BOOK = "book"
    PDF = "pdf"
    PERSONAL_NOTE = "personal_note"
    CHECKLIST = "checklist"
    RESEARCH = "research"
    SOP = "sop"
    AGENT_SKILL = "agent_skill"  # descriptive skill text; never executable


class DeclaredFormat(StrEnum):
    TEXT = "text/plain"
    MARKDOWN = "text/markdown"
    PDF = "application/pdf"


class Visibility(StrEnum):
    GLOBAL = "global"  # organisation reference library (approved by a reviewer/admin)
    PROJECT = "project"  # members of one project
    PRIVATE = "private"  # the owner only (within one project)


class CollectionStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class DocumentStatus(StrEnum):
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"
    DELETED = "deleted"  # tombstone: chunks, vectors and bytes are gone


class KnowledgeCollection(FrozenModel):
    id: Identifier
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    visibility: Visibility
    project_id: Identifier | None = None  # required for project/private
    owner_id: Identifier
    status: CollectionStatus = CollectionStatus.ACTIVE
    allow_external_embedding: bool = False
    created_at: datetime


class DocumentMetadata(FrozenModel):
    """Descriptive metadata only. There is deliberately no tools/capabilities field."""

    author: str | None = Field(default=None, max_length=300)
    edition: str | None = Field(default=None, max_length=100)
    published: str | None = Field(default=None, max_length=50)
    license_note: str | None = Field(default=None, max_length=500)
    tags: tuple[str, ...] = Field(default=(), max_length=30)
    source_url: str | None = Field(default=None, max_length=2048)


class KnowledgeDocument(FrozenModel):
    id: Identifier
    collection_id: Identifier
    project_id: Identifier | None
    visibility: Visibility
    owner_id: Identifier
    title: str = Field(min_length=1, max_length=300)
    source_type: SourceType
    declared_format: DeclaredFormat
    metadata: DocumentMetadata = DocumentMetadata()
    sha256: Sha256Hex  # raw bytes
    text_sha256: Sha256Hex  # normalised extracted text (near-duplicate detection)
    size_bytes: int = Field(ge=0)
    page_count: int | None = None
    status: DocumentStatus
    index_version: int = Field(default=0, ge=0)
    embedding_model: str | None = None
    chunk_count: int = 0
    limitations: tuple[str, ...] = ()
    reviewed_by: Identifier | None = None
    status_reason: str | None = Field(default=None, max_length=500)
    created_at: datetime
    updated_at: datetime


class KnowledgeChunk(FrozenModel):
    id: Identifier
    document_id: Identifier
    collection_id: Identifier
    ordinal: int = Field(ge=0)
    text: str = Field(min_length=1)  # redacted at ingestion
    text_sha256: Sha256Hex
    page_start: int | None = None  # 1-based PDF pages
    page_end: int | None = None
    line_start: int | None = None  # 1-based lines for text formats
    line_end: int | None = None
    section: str | None = Field(default=None, max_length=300)


class Citation(FrozenModel):
    document_id: Identifier
    document_title: str
    document_sha256: Sha256Hex
    chunk_id: Identifier
    chunk_sha256: Sha256Hex
    page_start: int | None = None
    page_end: int | None = None
    line_start: int | None = None
    line_end: int | None = None
    section: str | None = None
    quote: str = Field(max_length=400)

    @property
    def locator(self) -> str:
        if self.page_start is not None:
            pages = (f"p. {self.page_start}" if self.page_start == self.page_end
                     else f"pp. {self.page_start}-{self.page_end}")
            return pages + (f", {self.section}" if self.section else "")
        if self.line_start is not None:
            return f"lines {self.line_start}-{self.line_end}" + (
                f", {self.section}" if self.section else "")
        return self.section or "document"


class RetrievalHit(FrozenModel):
    citation: Citation
    text: str
    score: float
    vector_score: float
    keyword_score: float
    collection_id: Identifier
    source_type: SourceType
    suspicious_instructions: tuple[str, ...] = ()
    trust: Literal["untrusted"] = "untrusted"


class JobKind(StrEnum):
    INDEX = "index"
    REINDEX = "reindex"
    DELETE = "delete"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class IndexJob(FrozenModel):
    id: Identifier
    document_id: Identifier
    kind: JobKind
    status: JobStatus
    chunks: int = 0
    error: str | None = Field(default=None, max_length=500)
    requested_by: Identifier
    created_at: datetime
    finished_at: datetime | None = None


# ------------------------------------------------------------ security knowledge graph
class KgNodeKind(StrEnum):
    CONCEPT = "concept"
    REQUIREMENT = "requirement"
    WEAKNESS = "weakness"
    CONTROL = "control"
    TEST_CASE = "test_case"
    METHODOLOGY = "methodology"
    SOURCE = "source"  # a knowledge chunk


class KgEdgeKind(StrEnum):
    ADDRESSES = "addresses"  # test_case/requirement -> weakness
    CATEGORIZED_AS = "categorized_as"  # test_case/weakness -> concept
    VERIFIES = "verifies"  # test_case -> requirement
    MITIGATES = "mitigates"  # control -> weakness
    USES_METHOD = "uses_method"  # test_case -> methodology
    DESCRIBES = "describes"  # source -> any (from a document chunk)
    RELATED_TO = "related_to"


class ReviewState(StrEnum):
    APPROVED = "approved"
    CANDIDATE = "candidate"
    REJECTED = "rejected"


class KgNode(FrozenModel):
    id: Identifier
    kind: KgNodeKind
    key: str = Field(min_length=1, max_length=300)
    label: str = Field(min_length=1, max_length=300)
    scope: str = Field(min_length=1, max_length=200)  # "global" or a collection id
    provenance: str = Field(min_length=1, max_length=200)


class KgEdge(FrozenModel):
    id: Identifier
    kind: KgEdgeKind
    source: Identifier
    target: Identifier
    status: ReviewState
    provenance: str = Field(min_length=1, max_length=200)
    scope: str = Field(min_length=1, max_length=200)
    evidence_chunk_id: Identifier | None = None
    reviewed_by: Identifier | None = None


# ----------------------------------------------------------------- cross-run memory
class MemoryKind(StrEnum):
    OBSERVATION_SUMMARY = "observation_summary"
    HISTORICAL_FINDING = "historical_finding"
    METHODOLOGY_NOTE = "methodology_note"
    ENVIRONMENT_NOTE = "environment_note"
    FALSE_POSITIVE_NOTE = "false_positive_note"


class MemoryStatus(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REVOKED = "revoked"
    SUPERSEDED = "superseded"


class MemoryVisibility(StrEnum):
    PRIVATE = "private"  # default: the author only
    PROJECT = "project"  # members of the project, after independent review


class MemoryItem(FrozenModel):
    id: Identifier
    lineage_id: Identifier  # stable across versions
    version: int = Field(ge=1)
    project_id: Identifier
    kind: MemoryKind
    title: str = Field(min_length=3, max_length=300)
    body: str = Field(min_length=3, max_length=10_000)
    visibility: MemoryVisibility = MemoryVisibility.PRIVATE
    status: MemoryStatus = MemoryStatus.PROPOSED
    author_id: Identifier
    reviewed_by: Identifier | None = None
    source_engagement_id: Identifier
    source_run_id: Identifier | None = None
    evidence_ids: tuple[Identifier, ...] = ()
    created_at: datetime
    status_reason: str | None = Field(default=None, max_length=500)
    trust: Literal["untrusted"] = "untrusted"
