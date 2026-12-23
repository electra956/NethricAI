"""Durable Phase 4 stores: analyst corrections and coverage records (project-isolated)."""

from __future__ import annotations

from sqlalchemy import select

from secassess.contracts.mapping import CoverageRecord, MappingCorrection

from .db import Database
from .orm import CoverageEventRow, CoverageRecordRow, MappingCorrectionRow


class DatabaseCorrectionStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, c: MappingCorrection) -> None:
        with self._db.session() as sess:
            sess.add(MappingCorrectionRow(
                id=c.id, project_id=c.project_id, engagement_id=c.engagement_id,
                record_json=c.model_dump(mode="json"), created_at=c.created_at,
            ))

    def list(self, project_id: str, engagement_id: str) -> list[MappingCorrection]:
        with self._db.session() as sess:
            rows = sess.execute(
                select(MappingCorrectionRow)
                .where(MappingCorrectionRow.project_id == project_id,
                       MappingCorrectionRow.engagement_id == engagement_id)
                .order_by(MappingCorrectionRow.created_at, MappingCorrectionRow.id)
            ).scalars().all()
        return [MappingCorrection.model_validate(r.record_json) for r in rows]


def _pk(project_id: str, engagement_id: str, feature_id: str, test_case_id: str) -> str:
    return f"{project_id}|{engagement_id}|{feature_id}|{test_case_id}"


class DatabaseCoverageStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def get(self, project_id: str, engagement_id: str, feature_id: str,
            test_case_id: str) -> CoverageRecord | None:
        with self._db.session() as sess:
            row = sess.execute(select(CoverageRecordRow).where(
                CoverageRecordRow.pk == _pk(project_id, engagement_id, feature_id,
                                            test_case_id),
                CoverageRecordRow.project_id == project_id,
            )).scalar_one_or_none()
        return CoverageRecord.model_validate(row.record_json) if row else None

    def put(self, record: CoverageRecord) -> None:
        pk = _pk(record.project_id, record.engagement_id, record.feature_id,
                 record.test_case_id)
        data = record.model_dump(mode="json")
        with self._db.session() as sess:
            row = sess.get(CoverageRecordRow, pk)
            if row is None:
                sess.add(CoverageRecordRow(
                    pk=pk, project_id=record.project_id, engagement_id=record.engagement_id,
                    feature_id=record.feature_id, test_case_id=record.test_case_id,
                    state=record.state.value, record_json=data, updated_at=record.updated_at,
                ))
            else:
                row.state, row.record_json, row.updated_at = (
                    record.state.value, data, record.updated_at)
            sess.add(CoverageEventRow(pair_pk=pk, project_id=record.project_id,
                                      record_json=data, created_at=record.updated_at))

    def records(self, project_id: str, engagement_id: str) -> list[CoverageRecord]:
        with self._db.session() as sess:
            rows = sess.execute(select(CoverageRecordRow).where(
                CoverageRecordRow.project_id == project_id,
                CoverageRecordRow.engagement_id == engagement_id,
            )).scalars().all()
        return [CoverageRecord.model_validate(r.record_json) for r in rows]

    def history(self, project_id: str, engagement_id: str, feature_id: str,
                test_case_id: str) -> list[CoverageRecord]:
        with self._db.session() as sess:
            rows = sess.execute(
                select(CoverageEventRow)
                .where(CoverageEventRow.pair_pk == _pk(project_id, engagement_id, feature_id,
                                                       test_case_id),
                       CoverageEventRow.project_id == project_id)
                .order_by(CoverageEventRow.seq)
            ).scalars().all()
        return [CoverageRecord.model_validate(r.record_json) for r in rows]
