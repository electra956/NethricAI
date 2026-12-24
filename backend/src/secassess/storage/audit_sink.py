"""Durable, append-only, hash-chained audit log backed by SQLAlchemy."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, func, select

from secassess.audit.log import _hash_payload, verify_chain
from secassess.contracts.audit import GENESIS_HASH, AuditAction, AuditEvent
from secassess.contracts.common import (
    Principal,
    PrincipalKind,
    canonical_json,
    new_id,
    sha256_hex,
    utcnow,
)
from secassess.security.keys import SigningKey
from secassess.security.redaction import redact_value

from .db import Database
from .orm import AuditEventRow


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _row_to_event(row: AuditEventRow) -> AuditEvent:
    return AuditEvent(
        seq=row.seq,
        event_id=row.event_id,
        at=_ensure_utc(row.at),
        actor_id=row.actor_id,
        actor_kind=PrincipalKind(row.actor_kind),
        action=AuditAction(row.action),
        project_id=row.project_id,
        engagement_id=row.engagement_id,
        subject_id=row.subject_id,
        outcome=row.outcome,
        details=row.details_json,
        prev_hash=row.prev_hash,
        hash=row.hash,
        audit_identity=row.audit_identity,
        signature=row.signature,
    )


class DatabaseAuditLog:
    """Durable implementation of AuditSink with full hash-chain continuity across restarts."""

    def __init__(self, db: Database, signer: SigningKey) -> None:
        self._db = db
        self._signer = signer
        self._lock = threading.Lock()
        self._listeners: list[Callable[[AuditEvent], None]] = []
        self.listener_errors = 0

    def add_listener(self, fn: Callable[[AuditEvent], None]) -> None:
        """Observe committed events (read-only projections such as workflow telemetry).
        Listener failures are counted and never affect the audit append."""
        self._listeners.append(fn)

    @property
    def identity(self) -> str:
        return self._signer.identity

    def append(
        self,
        *,
        actor: Principal,
        action: AuditAction,
        outcome: str,
        project_id: str | None = None,
        engagement_id: str | None = None,
        subject_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        # Normalise to JSON-safe values *before* hashing so the stored, hashed and
        # re-verified forms are identical (e.g. datetimes become strings).
        clean = json.loads(canonical_json(redact_value(details or {})))
        with self._lock, self._db.session() as sess:
            last = sess.execute(
                select(AuditEventRow).order_by(desc(AuditEventRow.seq)).limit(1)
            ).scalar_one_or_none()
            seq = (last.seq + 1) if last is not None else 0
            prev = last.hash if last is not None else GENESIS_HASH
            event_id = new_id("aud")
            at = utcnow()
            payload = _hash_payload(
                seq,
                event_id,
                at,
                actor.id,
                actor.kind,
                action,
                project_id,
                engagement_id,
                subject_id,
                outcome,
                clean,
                prev,
                self._signer.identity,
            )
            digest = sha256_hex(payload)
            signature = self._signer.sign(digest.encode())
            row = AuditEventRow(
                seq=seq,
                event_id=event_id,
                at=at,
                actor_id=actor.id,
                actor_kind=actor.kind.value,
                action=action.value,
                project_id=project_id,
                engagement_id=engagement_id,
                subject_id=subject_id,
                outcome=outcome,
                details_json=clean,
                prev_hash=prev,
                hash=digest,
                audit_identity=self._signer.identity,
                signature=signature,
            )
            sess.add(row)
            event = _row_to_event(row)
        for fn in tuple(self._listeners):
            try:
                fn(event)
            except Exception:
                self.listener_errors += 1
        return event

    def events(self, *, project_id: str | None = None) -> Sequence[AuditEvent]:
        with self._db.session() as sess:
            stmt = select(AuditEventRow).order_by(AuditEventRow.seq.asc())
            if project_id is not None:
                stmt = stmt.where(AuditEventRow.project_id == project_id)
            rows = sess.execute(stmt).scalars().all()
            return tuple(_row_to_event(r) for r in rows)

    def verify_all(self) -> list[str]:
        return verify_chain(self.events(), self._signer)

    def count(self) -> int:
        with self._db.session() as sess:
            return int(sess.execute(select(func.count()).select_from(AuditEventRow)).scalar_one())

    def latest(self, action: AuditAction) -> AuditEvent | None:
        with self._db.session() as sess:
            row = sess.execute(
                select(AuditEventRow).where(AuditEventRow.action == action.value)
                .order_by(AuditEventRow.seq.desc()).limit(1)
            ).scalar_one_or_none()
            return _row_to_event(row) if row is not None else None
