"""Evidence capture with provenance, SHA-256 byte integrity and project isolation."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import AuthorizationDecision
from secassess.contracts.common import Confidence, Principal, PrincipalKind, new_id, sha256_hex
from secassess.contracts.evidence import (
    INTEGRITY_SCOPE_NOTE,
    Evidence,
    EvidenceArtifact,
    Provenance,
)
from secassess.policy.registries import EngagementRegistry
from secassess.policy.service import PolicyService

RECORDER_PRINCIPAL = Principal(id="svc.evidence", kind=PrincipalKind.SYSTEM)


@dataclass(frozen=True)
class IntegrityResult:
    matches: bool
    expected_sha256: str
    actual_sha256: str
    note: str = INTEGRITY_SCOPE_NOTE


def verify_bytes(artifact: EvidenceArtifact, data: bytes) -> IntegrityResult:
    actual = sha256_hex(data)
    return IntegrityResult(
        matches=actual == artifact.sha256 and len(data) == artifact.size_bytes,
        expected_sha256=artifact.sha256,
        actual_sha256=actual,
    )


class ProjectIsolationError(PermissionError):
    pass


class BlobStore(Protocol):
    def put(self, project_id: str, data: bytes) -> str: ...

    def get(self, project_id: str, key: str) -> bytes: ...


class EvidenceIndex(Protocol):
    """Stores evidence metadata so it can be listed and re-verified later."""

    def save(self, evidence: Evidence) -> None: ...

    def get(self, project_id: str, evidence_id: str) -> Evidence | None: ...


class InMemoryEvidenceIndex:
    def __init__(self) -> None:
        self._items: dict[tuple[str, str], Evidence] = {}
        self._lock = threading.Lock()

    def save(self, evidence: Evidence) -> None:
        with self._lock:
            self._items[(evidence.project_id, evidence.id)] = evidence

    def get(self, project_id: str, evidence_id: str) -> Evidence | None:
        with self._lock:
            return self._items.get((project_id, evidence_id))


class InMemoryBlobStore:
    """Content-addressed, project-namespaced blob store (object storage later)."""

    def __init__(self) -> None:
        self._blobs: dict[str, bytes] = {}
        self._lock = threading.Lock()

    def put(self, project_id: str, data: bytes) -> str:
        key = f"{project_id}/{sha256_hex(data)}"
        with self._lock:
            self._blobs[key] = bytes(data)
        return key

    def get(self, project_id: str, key: str) -> bytes:
        if not key.startswith(f"{project_id}/"):
            raise ProjectIsolationError("blob belongs to a different project")
        with self._lock:
            return self._blobs[key]

    def _tamper_for_tests(self, key: str, data: bytes) -> None:
        self._blobs[key] = data


class EvidenceRecorder:
    """Evidence can only be recorded under a verified, allowed policy decision."""

    def __init__(
        self,
        *,
        policy: PolicyService,
        engagements: EngagementRegistry,
        store: BlobStore,
        audit: AuditSink,
        index: EvidenceIndex | None = None,
    ) -> None:
        self._policy = policy
        self._engagements = engagements
        self._store = store
        self._audit = audit
        self._index: EvidenceIndex = index if index is not None else InMemoryEvidenceIndex()

    def record(
        self,
        *,
        engagement_id: str,
        decision: AuthorizationDecision,
        data: bytes,
        media_type: str,
        provenance: Provenance,
        summary: str,
        confidence: Confidence,
        limitations: Sequence[str],
    ) -> Evidence:
        rec = self._engagements.get(engagement_id)
        if rec is None or rec.pinned_digest != decision.engagement_digest:
            raise PermissionError("decision does not belong to this engagement")
        if not (self._policy.verify_decision(decision) and decision.allowed):
            raise PermissionError("evidence requires a verified allow decision")
        if provenance.decision_id != decision.decision_id:
            raise PermissionError("provenance must reference the authorizing decision")
        project_id = rec.engagement.project_id
        key = self._store.put(project_id, data)
        evidence = Evidence(
            id=new_id("evd"),
            project_id=project_id,
            engagement_id=engagement_id,
            artifact=EvidenceArtifact(
                sha256=sha256_hex(data),
                size_bytes=len(data),
                media_type=media_type,
                storage_ref=key,
            ),
            provenance=provenance,
            summary=summary,
            confidence=confidence,
            limitations=tuple(limitations),
        )
        self._index.save(evidence)
        self._audit.append(
            actor=RECORDER_PRINCIPAL,
            action=AuditAction.EVIDENCE_RECORDED,
            outcome="recorded",
            project_id=project_id,
            engagement_id=engagement_id,
            subject_id=evidence.id,
            details={"sha256": evidence.artifact.sha256, "decision_id": decision.decision_id},
        )
        return evidence

    def verify(self, evidence: Evidence) -> IntegrityResult:
        data = self._store.get(evidence.project_id, evidence.artifact.storage_ref)
        return verify_bytes(evidence.artifact, data)

    def get(self, project_id: str, evidence_id: str) -> Evidence | None:
        return self._index.get(project_id, evidence_id)

    def read_verified(self, project_id: str, evidence_id: str) -> bytes | None:
        """Stored bytes only if they still match their recorded SHA-256; else None."""
        evidence = self._index.get(project_id, evidence_id)
        if evidence is None:
            return None
        try:
            data = self._store.get(project_id, evidence.artifact.storage_ref)
        except (KeyError, ProjectIsolationError):
            return None
        return data if verify_bytes(evidence.artifact, data).matches else None

    def verify_id(self, project_id: str, evidence_id: str) -> IntegrityResult | None:
        """Re-hash stored bytes for an indexed evidence item; None if it is unknown."""
        evidence = self._index.get(project_id, evidence_id)
        if evidence is None:
            return None
        try:
            return self.verify(evidence)
        except (KeyError, ProjectIsolationError):
            return IntegrityResult(False, evidence.artifact.sha256, "missing")
