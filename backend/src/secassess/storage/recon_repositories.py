"""Durable Phase 3 stores: observations, evidence index and evidence blobs.

Every query filters by ``project_id``; blob keys are project-namespaced and a read
with another project's id raises ``ProjectIsolationError``.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from secassess.contracts.common import sha256_hex, utcnow
from secassess.contracts.evidence import Evidence
from secassess.contracts.recon import ReconModule, ReconObservation, ScopeStatus
from secassess.evidence.integrity import ProjectIsolationError
from secassess.recon.store import StoredObservation

from .db import Database
from .orm import EvidenceBlobRow, EvidenceRow, ReconObservationRow


class DatabaseObservationStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def put(self, obs: ReconObservation) -> None:
        record = obs.model_dump(mode="json")
        with self._db.session() as sess:
            row = sess.get(ReconObservationRow, obs.id)
            if row is not None and row.project_id != obs.project_id:
                raise ProjectIsolationError("observation id collision across projects")
            if row is None:
                row = ReconObservationRow(id=obs.id, project_id=obs.project_id)
                sess.add(row)
            row.engagement_id = obs.engagement_id
            row.module = obs.module.value
            row.kind = obs.kind
            row.origin = obs.origin.value
            row.scope_status = obs.scope_status.value
            row.subject = obs.subject
            row.record_json = record
            row.record_digest = obs.digest()
            row.first_seen_at = obs.first_seen_at
            row.last_seen_at = obs.last_seen_at

    def _row(self, project_id: str, obs_id: str) -> ReconObservationRow | None:
        with self._db.session() as sess:
            return sess.execute(
                select(ReconObservationRow).where(
                    ReconObservationRow.project_id == project_id,
                    ReconObservationRow.id == obs_id,
                )
            ).scalar_one_or_none()

    def get_stored(self, project_id: str, obs_id: str) -> StoredObservation | None:
        row = self._row(project_id, obs_id)
        return StoredObservation(dict(row.record_json), row.record_digest) if row else None

    def get(self, project_id: str, obs_id: str) -> ReconObservation | None:
        row = self._row(project_id, obs_id)
        return ReconObservation.model_validate(row.record_json) if row else None

    def list(
        self,
        project_id: str,
        *,
        engagement_id: str | None = None,
        module: ReconModule | None = None,
        scope_status: ScopeStatus | None = None,
    ) -> list[ReconObservation]:
        stmt = select(ReconObservationRow).where(ReconObservationRow.project_id == project_id)
        if engagement_id is not None:
            stmt = stmt.where(ReconObservationRow.engagement_id == engagement_id)
        if module is not None:
            stmt = stmt.where(ReconObservationRow.module == module.value)
        if scope_status is not None:
            stmt = stmt.where(ReconObservationRow.scope_status == scope_status.value)
        stmt = stmt.order_by(
            ReconObservationRow.module, ReconObservationRow.kind, ReconObservationRow.subject
        )
        with self._db.session() as sess:
            rows = sess.execute(stmt).scalars().all()
        return [ReconObservation.model_validate(r.record_json) for r in rows]


class DatabaseEvidenceIndex:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, evidence: Evidence) -> None:
        with self._db.session() as sess:
            sess.add(
                EvidenceRow(
                    id=evidence.id,
                    project_id=evidence.project_id,
                    engagement_id=evidence.engagement_id,
                    sha256=evidence.artifact.sha256,
                    record_json=evidence.model_dump(mode="json"),
                    created_at=utcnow(),
                )
            )

    def get(self, project_id: str, evidence_id: str) -> Evidence | None:
        with self._db.session() as sess:
            row = sess.execute(
                select(EvidenceRow).where(
                    EvidenceRow.project_id == project_id, EvidenceRow.id == evidence_id
                )
            ).scalar_one_or_none()
        return Evidence.model_validate(row.record_json) if row else None

    def list(self, project_id: str, engagement_id: str | None = None) -> list[dict[str, Any]]:
        stmt = select(EvidenceRow).where(EvidenceRow.project_id == project_id)
        if engagement_id is not None:
            stmt = stmt.where(EvidenceRow.engagement_id == engagement_id)
        with self._db.session() as sess:
            rows = sess.execute(stmt.order_by(EvidenceRow.created_at)).scalars().all()
        return [dict(r.record_json) for r in rows]


class DatabaseBlobStore:
    """Content-addressed, project-namespaced evidence bytes."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def put(self, project_id: str, data: bytes) -> str:
        key = f"{project_id}/{sha256_hex(data)}"
        with self._db.session() as sess:
            if sess.get(EvidenceBlobRow, key) is None:
                sess.add(
                    EvidenceBlobRow(
                        key=key,
                        project_id=project_id,
                        size_bytes=len(data),
                        data=bytes(data),
                        created_at=utcnow(),
                    )
                )
        return key

    def get(self, project_id: str, key: str) -> bytes:
        if not key.startswith(f"{project_id}/"):
            raise ProjectIsolationError("blob belongs to a different project")
        with self._db.session() as sess:
            row = sess.execute(
                select(EvidenceBlobRow).where(
                    EvidenceBlobRow.key == key, EvidenceBlobRow.project_id == project_id
                )
            ).scalar_one_or_none()
            if row is None:
                raise KeyError(key)
            return bytes(row.data)


__all__ = ["DatabaseBlobStore", "DatabaseEvidenceIndex", "DatabaseObservationStore"]
