"""Append-only, hash-chained audit log signed by an independent audit identity.

The audit signer key is distinct from the policy and approval keys. Callers can
append events but cannot choose seq, hashes or signatures, and details are
redacted before hashing so secrets never enter the audit trail.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from datetime import datetime
from typing import Any, Protocol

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


class AuditSink(Protocol):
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
    ) -> AuditEvent: ...

    def events(self) -> Sequence[AuditEvent]: ...


def _hash_payload(
    seq: int,
    event_id: str,
    at: datetime,
    actor_id: str,
    actor_kind: PrincipalKind,
    action: AuditAction,
    project_id: str | None,
    engagement_id: str | None,
    subject_id: str | None,
    outcome: str,
    details: dict[str, Any],
    prev_hash: str,
    audit_identity: str,
) -> bytes:
    return canonical_json(
        {
            "seq": seq,
            "event_id": event_id,
            "at": at.isoformat(),
            "actor_id": actor_id,
            "actor_kind": actor_kind.value,
            "action": action.value,
            "project_id": project_id,
            "engagement_id": engagement_id,
            "subject_id": subject_id,
            "outcome": outcome,
            "details": details,
            "prev_hash": prev_hash,
            "audit_identity": audit_identity,
        }
    )


class InMemoryAuditLog:
    """Reference implementation. A durable PostgreSQL sink follows in a later phase."""

    def __init__(self, signer: SigningKey) -> None:
        self._signer = signer
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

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
        clean = redact_value(details or {})
        with self._lock:
            seq = len(self._events)
            prev = self._events[-1].hash if self._events else GENESIS_HASH
            event_id = new_id("aud")
            at = utcnow()
            payload = _hash_payload(
                seq, event_id, at, actor.id, actor.kind, action, project_id,
                engagement_id, subject_id, outcome, clean, prev, self._signer.identity,
            )
            digest = sha256_hex(payload)
            event = AuditEvent(
                seq=seq,
                event_id=event_id,
                at=at,
                actor_id=actor.id,
                actor_kind=actor.kind,
                action=action,
                project_id=project_id,
                engagement_id=engagement_id,
                subject_id=subject_id,
                outcome=outcome,
                details=clean,
                prev_hash=prev,
                hash=digest,
                audit_identity=self._signer.identity,
                signature=self._signer.sign(digest.encode()),
            )
            self._events.append(event)
            return event

    def events(self) -> Sequence[AuditEvent]:
        with self._lock:
            return tuple(self._events)


def verify_chain(events: Sequence[AuditEvent], verifier: SigningKey) -> list[str]:
    """Return a list of integrity problems; empty means the chain verifies."""
    problems: list[str] = []
    prev = GENESIS_HASH
    for i, e in enumerate(events):
        if e.seq != i:
            problems.append(f"seq gap at index {i}")
        if e.prev_hash != prev:
            problems.append(f"broken link at seq {e.seq}")
        payload = _hash_payload(
            e.seq, e.event_id, e.at, e.actor_id, e.actor_kind, e.action, e.project_id,
            e.engagement_id, e.subject_id, e.outcome, e.details, e.prev_hash, e.audit_identity,
        )
        if sha256_hex(payload) != e.hash:
            problems.append(f"hash mismatch at seq {e.seq}")
        if e.audit_identity != verifier.identity or not verifier.verify(
            e.hash.encode(), e.signature
        ):
            problems.append(f"bad signature at seq {e.seq}")
        prev = e.hash
    return problems
