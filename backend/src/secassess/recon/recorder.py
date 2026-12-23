"""Turn module drafts into persisted, scope-labelled, evidence-backed observations.

Each write is anchored in the signed audit chain (``observation.recorded`` carries
the record digest), so verification can detect a tampered record even if an attacker
also rewrote the stored digest. Verification covers byte integrity only.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from pydantic import ValidationError

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import AuthorizationDecision
from secassess.contracts.common import Confidence, Principal, sha256_hex, utcnow
from secassess.contracts.engagement import ApprovedEngagement
from secassess.contracts.evidence import INTEGRITY_SCOPE_NOTE, Evidence, Provenance
from secassess.contracts.observation import SourceKind, SourceRef
from secassess.contracts.recon import (
    ObservationOrigin,
    ObservationProvenance,
    ReconObservation,
    stable_observation_id,
)
from secassess.evidence.integrity import EvidenceRecorder

from .modules import ObservationDraft
from .scope_status import classify
from .store import ObservationStore


@dataclass(frozen=True)
class CaptureContext:
    engagement: ApprovedEngagement
    decision: AuthorizationDecision
    task_id: str
    capability_id: str
    collected_by: Principal
    origin: ObservationOrigin
    source_kind: SourceKind
    source_label: str
    source_uri: str
    tool_name: str
    tool_version: str


@dataclass(frozen=True)
class RecordResult:
    evidence: Evidence
    observations: tuple[ReconObservation, ...]


@dataclass(frozen=True)
class ObservationIntegrity:
    observation_id: str
    ok: bool
    problems: tuple[str, ...]
    note: str = INTEGRITY_SCOPE_NOTE


CONFLICT_KEY = "conflicting_attributes"
# Attributes that describe where a sighting came from, not the subject itself.
_PROVENANCE_KEYS = frozenset({"source_record", "derived_from"})
CONFLICT_NOTE = ("Sightings of this subject disagree; attributes listed in "
                 "conflicting_attributes must be reconciled by an analyst.")


class ObservationRecorder:
    def __init__(
        self,
        *,
        evidence: EvidenceRecorder,
        store: ObservationStore,
        audit: AuditSink,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._evidence = evidence
        self._store = store
        self._audit = audit
        self._clock = clock

    @property
    def store(self) -> ObservationStore:
        return self._store

    def record(
        self,
        ctx: CaptureContext,
        drafts: Sequence[ObservationDraft],
        *,
        raw: bytes,
        media_type: str,
        summary: str,
        evidence_limitations: Sequence[str],
    ) -> RecordResult:
        eng = ctx.engagement
        source_digest = sha256_hex(raw)
        evidence = self._evidence.record(
            engagement_id=eng.id,
            decision=ctx.decision,
            data=raw,
            media_type=media_type,
            provenance=Provenance(
                collected_by=ctx.collected_by.id,
                capability_id=ctx.capability_id,
                decision_id=ctx.decision.decision_id,
                task_id=ctx.task_id,
                tool_name=ctx.tool_name,
                tool_version=ctx.tool_version,
                sources=(SourceRef(kind=ctx.source_kind, uri=ctx.source_uri[:2048]),),
            ),
            summary=summary[:4000],
            confidence=Confidence.MEDIUM,
            limitations=tuple(evidence_limitations),
        )
        provenance = ObservationProvenance(
            capability_id=ctx.capability_id,
            decision_id=ctx.decision.decision_id,
            task_id=ctx.task_id,
            collected_by=ctx.collected_by.id,
            tool_name=ctx.tool_name,
            tool_version=ctx.tool_version,
            source_kind=ctx.source_kind,
            source_label=ctx.source_label[:200],
            source_digest=source_digest,
        )
        now = self._clock()
        batch: dict[str, ReconObservation] = {}
        for d in drafts:
            oid = stable_observation_id(eng.project_id, eng.id, d.module, d.kind, d.subject)
            if oid in batch:
                continue  # one sighting per batch; first draft wins deterministically
            status, reason = classify(d.scope_subject, eng)
            fresh = ReconObservation(
                id=oid,
                project_id=eng.project_id,
                engagement_id=eng.id,
                module=d.module,
                kind=d.kind,
                origin=ctx.origin,
                subject=d.subject[:2048],
                attributes=d.attributes,
                scope_status=status,
                scope_reason=reason,
                confidence=d.confidence,
                evidence_refs=(evidence.id,),
                limitations=d.limitations,
                provenance=provenance,
                first_seen_at=now,
                last_seen_at=now,
            )
            batch[oid] = self._merge(fresh)
        for obs in batch.values():
            self._store.put(obs)
            self._audit.append(
                actor=ctx.collected_by,
                action=AuditAction.OBSERVATION_RECORDED,
                outcome=obs.scope_status.value,
                project_id=obs.project_id,
                engagement_id=obs.engagement_id,
                subject_id=obs.id,
                details={
                    "digest": obs.digest(),
                    "module": obs.module.value,
                    "kind": obs.kind,
                    "evidence_id": evidence.id,
                    "sightings": obs.sightings,
                },
            )
        return RecordResult(evidence, tuple(batch.values()))

    def _merge(self, fresh: ReconObservation) -> ReconObservation:
        existing = self._store.get(fresh.project_id, fresh.id)
        if existing is None:
            return fresh
        data = fresh.model_dump()
        data.update(
            first_seen_at=existing.first_seen_at,
            sightings=existing.sightings + 1,
            evidence_refs=tuple(sorted({*existing.evidence_refs, *fresh.evidence_refs})),
        )
        # Phase 9 (ADR-056): sightings that disagree are never silently merged. The latest
        # values are kept, but the disagreeing attribute names stay recorded (sticky), so
        # nothing downstream can rely on them without an analyst reconciling the evidence.
        raw_prior = existing.attributes.get(CONFLICT_KEY)
        prior = raw_prior if isinstance(raw_prior, tuple) else ()
        changed = sorted(
            k for k in {*existing.attributes, *fresh.attributes} - {CONFLICT_KEY, *_PROVENANCE_KEYS}
            if existing.attributes.get(k) != fresh.attributes.get(k)
        )
        conflicts = tuple(sorted({*prior, *changed}))
        if conflicts:
            attrs = dict(data["attributes"])
            attrs[CONFLICT_KEY] = conflicts
            data["attributes"] = attrs
            note = CONFLICT_NOTE
            if note not in data["limitations"]:
                data["limitations"] = (*data["limitations"], note)
        return ReconObservation.model_validate(data)

    # ---------------------------------------------------------------- verification
    def verify(self, project_id: str, obs_id: str) -> ObservationIntegrity | None:
        stored = self._store.get_stored(project_id, obs_id)
        if stored is None:
            return None
        problems: list[str] = []
        obs: ReconObservation | None
        try:
            obs = ReconObservation.model_validate(stored.record)
        except ValidationError:
            obs = None
            problems.append("stored record fails contract validation")
        if obs is not None:
            if obs.project_id != project_id or obs.id != obs_id:
                problems.append("stored record identity does not match its key")
            if obs.digest() != stored.digest:
                problems.append("record digest does not match stored digest")
        anchor = self._anchored_digest(AuditAction.OBSERVATION_RECORDED, project_id, obs_id)
        if anchor is None:
            problems.append("no audit anchor for this observation")
        elif anchor != stored.digest or (obs is not None and obs.digest() != anchor):
            problems.append("record digest does not match the audit-chain anchor")
        for eid in obs.evidence_refs if obs is not None else ():
            ev = self._evidence.get(project_id, eid)
            if ev is None:
                problems.append(f"evidence {eid} not found")
                continue
            ev_anchor = self._anchored_value(AuditAction.EVIDENCE_RECORDED, project_id, eid)
            if ev_anchor != ev.artifact.sha256:
                problems.append(f"evidence {eid} metadata does not match the audit-chain anchor")
            result = self._evidence.verify_id(project_id, eid)
            if result is None or not result.matches:
                problems.append(f"evidence {eid} bytes do not match their SHA-256")
        return ObservationIntegrity(obs_id, not problems, tuple(problems))

    def _anchored_value(self, action: AuditAction, project_id: str, subject: str) -> str | None:
        key = "digest" if action is AuditAction.OBSERVATION_RECORDED else "sha256"
        for e in reversed(self._audit.events()):
            if e.action is action and e.subject_id == subject and e.project_id == project_id:
                value = e.details.get(key)
                return value if isinstance(value, str) else None
        return None

    def _anchored_digest(self, action: AuditAction, project_id: str, subject: str) -> str | None:
        return self._anchored_value(action, project_id, subject)
