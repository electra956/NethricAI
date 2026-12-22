"""Evidence with provenance and byte-integrity metadata.

SHA-256 proves the stored bytes are unchanged since capture. It does NOT prove that
the evidence is correct, complete, or that any issue is exploitable.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import Field

from .common import Confidence, FrozenModel, Identifier, Sha256Hex, utcnow
from .observation import SourceRef

INTEGRITY_SCOPE_NOTE = (
    "SHA-256 verifies byte integrity of the stored artifact only; it does not establish "
    "correctness, completeness or exploitability."
)


class EvidenceArtifact(FrozenModel):
    sha256: Sha256Hex
    size_bytes: int = Field(ge=0)
    media_type: str = Field(min_length=1, max_length=200)
    storage_ref: str = Field(min_length=1, max_length=1024)  # project-namespaced blob key


class Provenance(FrozenModel):
    collected_by: Identifier
    capability_id: Identifier
    decision_id: Identifier
    task_id: Identifier
    tool_name: str = Field(min_length=1, max_length=200)
    tool_version: str = Field(min_length=1, max_length=100)
    sources: tuple[SourceRef, ...] = Field(min_length=1)
    observation_ids: tuple[Identifier, ...] = ()
    collected_at: datetime = Field(default_factory=utcnow)


class Evidence(FrozenModel):
    id: Identifier
    project_id: Identifier
    engagement_id: Identifier
    artifact: EvidenceArtifact
    provenance: Provenance
    summary: str = Field(min_length=1, max_length=4000)
    confidence: Confidence
    limitations: tuple[str, ...] = Field(min_length=1)
    integrity_note: str = INTEGRITY_SCOPE_NOTE
