"""Coverage service: matrix of mapped (feature, test case) pairs and their states.

Rules (fail safe — unknown is never "passed"):
* Every mapped pair starts ``not_assessed``; nothing is inferred into a result.
* Only human analysts change states; agents cannot. Leaving ``pending_approval`` for
  ``in_progress`` needs an ``action_approver`` who is not the requester.
* ``passed`` / ``failed`` need a reason and at least one evidence id from this engagement
  whose bytes still verify. ``inconclusive`` and ``not_applicable`` need a reason.
* Cases requiring per-action approval cannot skip ``pending_approval``; isolated-lab-only
  cases cannot start outside an isolated-lab engagement.
* A stored pass/fail is reported as ``inconclusive`` (effective state) when the test-case
  wording changed since, or its evidence no longer verifies.
Coverage records are bookkeeping only: changing a state never executes anything.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, utcnow
from secassess.contracts.engagement import Environment
from secassess.contracts.mapping import (
    ApplicationGraph,
    ApprovalRequirement,
    CoverageRecord,
    CoverageState,
    TestCaseCatalog,
)
from secassess.evidence.integrity import EvidenceRecorder
from secassess.mapping.service import FeatureView, MappingService

from .mapping import MappedPair, facts_for, map_feature
from .math import CoverageSummary, rollup, summarize

S = CoverageState
TRANSITIONS: dict[CoverageState, frozenset[CoverageState]] = {
    S.NOT_ASSESSED: frozenset({S.PLANNED, S.NOT_APPLICABLE, S.BLOCKED}),
    S.PLANNED: frozenset({S.PENDING_APPROVAL, S.IN_PROGRESS, S.BLOCKED, S.NOT_APPLICABLE,
                          S.NOT_ASSESSED}),
    S.PENDING_APPROVAL: frozenset({S.IN_PROGRESS, S.BLOCKED, S.PLANNED}),
    S.IN_PROGRESS: frozenset({S.PASSED, S.FAILED, S.INCONCLUSIVE, S.BLOCKED}),
    S.BLOCKED: frozenset({S.PLANNED, S.NOT_ASSESSED}),
    S.INCONCLUSIVE: frozenset({S.PLANNED, S.IN_PROGRESS}),
    S.PASSED: frozenset({S.IN_PROGRESS}),  # re-test
    S.FAILED: frozenset({S.IN_PROGRESS}),
    S.NOT_APPLICABLE: frozenset({S.NOT_ASSESSED}),
}
NEEDS_REASON = frozenset({S.PASSED, S.FAILED, S.INCONCLUSIVE, S.NOT_APPLICABLE, S.BLOCKED})
NEEDS_EVIDENCE = frozenset({S.PASSED, S.FAILED})


class CoverageError(ValueError):
    pass


class CoveragePermissionError(PermissionError):
    pass


class CoverageStore(Protocol):
    def get(self, project_id: str, engagement_id: str, feature_id: str,
            test_case_id: str) -> CoverageRecord | None: ...

    def put(self, record: CoverageRecord) -> None: ...

    def records(self, project_id: str, engagement_id: str) -> list[CoverageRecord]: ...

    def history(self, project_id: str, engagement_id: str, feature_id: str,
                test_case_id: str) -> list[CoverageRecord]: ...


class InMemoryCoverageStore:
    def __init__(self) -> None:
        self._current: dict[tuple[str, str, str, str], CoverageRecord] = {}
        self._history: list[CoverageRecord] = []
        self._lock = threading.Lock()

    def get(self, project_id: str, engagement_id: str, feature_id: str,
            test_case_id: str) -> CoverageRecord | None:
        with self._lock:
            return self._current.get((project_id, engagement_id, feature_id, test_case_id))

    def put(self, record: CoverageRecord) -> None:
        with self._lock:
            key = (record.project_id, record.engagement_id, record.feature_id,
                   record.test_case_id)
            self._current[key] = record
            self._history.append(record)

    def records(self, project_id: str, engagement_id: str) -> list[CoverageRecord]:
        with self._lock:
            return [r for (p, e, _, _), r in self._current.items()
                    if p == project_id and e == engagement_id]

    def history(self, project_id: str, engagement_id: str, feature_id: str,
                test_case_id: str) -> list[CoverageRecord]:
        with self._lock:
            return [r for r in self._history
                    if (r.project_id, r.engagement_id, r.feature_id, r.test_case_id)
                    == (project_id, engagement_id, feature_id, test_case_id)]


@dataclass(frozen=True)
class CoverageItem:
    pair: MappedPair
    record: CoverageRecord | None
    state: CoverageState  # stored state (not_assessed when no record)
    effective_state: CoverageState
    stale_reason: str | None


@dataclass(frozen=True)
class FeatureCoverage:
    view: FeatureView
    items: tuple[CoverageItem, ...]
    rollup: CoverageState
    summary: CoverageSummary


@dataclass(frozen=True)
class CoverageMatrix:
    graph: ApplicationGraph
    features: tuple[FeatureCoverage, ...]
    summary: CoverageSummary
    by_area: dict[str, CoverageSummary]
    orphans: tuple[CoverageRecord, ...]  # records whose feature/case is no longer mapped


class CoverageService:
    def __init__(
        self,
        *,
        mapping: MappingService,
        catalog: Callable[[], TestCaseCatalog],
        store: CoverageStore,
        evidence: EvidenceRecorder,
        audit: AuditSink,
        environment_of: Callable[[str], Environment | None],
    ) -> None:
        self._mapping = mapping
        self._catalog = catalog
        self._store = store
        self._evidence = evidence
        self._audit = audit
        self._environment_of = environment_of

    def _effective(self, pair: MappedPair, rec: CoverageRecord | None,
                   project_id: str) -> tuple[CoverageState, str | None]:
        if rec is None:
            return S.NOT_ASSESSED, None
        if rec.state not in NEEDS_EVIDENCE:
            stale = (rec.test_case_digest != pair.test_case.digest())
            return rec.state, ("test case changed since recorded" if stale else None)
        if rec.test_case_digest != pair.test_case.digest():
            return S.INCONCLUSIVE, "test case changed since the result was recorded"
        for ev in rec.evidence_ids:
            if self._evidence.read_verified(project_id, ev) is None:
                return S.INCONCLUSIVE, f"evidence {ev} no longer verifies"
        return rec.state, None

    def matrix(self, project_id: str, engagement_id: str) -> CoverageMatrix:
        g = self._mapping.graph(project_id, engagement_id)
        catalog = self._catalog()
        records = {(r.feature_id, r.test_case_id): r
                   for r in self._store.records(project_id, engagement_id)}
        used: set[tuple[str, str]] = set()
        features: list[FeatureCoverage] = []
        area_states: dict[str, list[CoverageState]] = {}
        all_states: list[CoverageState] = []
        for view in self._mapping.features(g):
            items: list[CoverageItem] = []
            for pair in map_feature(facts_for(view, g), catalog):
                key = (pair.feature_id, pair.test_case.id)
                used.add(key)
                rec = records.get(key)
                eff, stale = self._effective(pair, rec, project_id)
                items.append(CoverageItem(pair, rec, rec.state if rec else S.NOT_ASSESSED,
                                          eff, stale))
                area_states.setdefault(pair.test_case.objective_area, []).append(eff)
                all_states.append(eff)
            states = [i.effective_state for i in items]
            features.append(FeatureCoverage(view, tuple(items), rollup(states),
                                            summarize(states)))
        orphans = tuple(r for k, r in records.items() if k not in used)
        return CoverageMatrix(
            graph=g, features=tuple(features), summary=summarize(all_states),
            by_area={a: summarize(s) for a, s in sorted(area_states.items())}, orphans=orphans,
        )

    def update(
        self,
        *,
        project_id: str,
        engagement_id: str,
        feature_id: str,
        test_case_id: str,
        new_state: CoverageState,
        actor: Principal,
        reason: str | None,
        evidence_ids: tuple[str, ...] = (),
    ) -> CoverageRecord:
        if actor.kind is not PrincipalKind.HUMAN:
            raise CoveragePermissionError("only humans record coverage; agents may propose")
        m = self.matrix(project_id, engagement_id)
        item = next((i for f in m.features for i in f.items
                     if f.view.node.id == feature_id and i.pair.test_case.id == test_case_id),
                    None)
        if item is None:
            raise CoverageError("this test case is not mapped to this feature")
        current = item.record.state if item.record else S.NOT_ASSESSED
        if new_state not in TRANSITIONS[current]:
            raise CoverageError(f"transition {current.value} -> {new_state.value} not allowed")
        case = item.pair.test_case
        approving = current is S.PENDING_APPROVAL and new_state is S.IN_PROGRESS
        if approving:
            if not actor.has_role(Role.ACTION_APPROVER):
                raise CoveragePermissionError("approval needs a human action_approver")
            if item.record is not None and actor.id == item.record.requested_by:
                raise CoveragePermissionError("requesters cannot approve their own request")
        elif not actor.has_role(Role.ANALYST):
            raise CoveragePermissionError("analyst role required")
        if (current is S.PLANNED and new_state is S.IN_PROGRESS
                and case.approval_requirement is ApprovalRequirement.PER_ACTION_APPROVAL):
            raise CoverageError("this test case requires approval: move to pending_approval")
        if new_state is S.IN_PROGRESS and case.approval_requirement is (
            ApprovalRequirement.ISOLATED_LAB_ONLY
        ) and self._environment_of(engagement_id) is not Environment.ISOLATED_LAB:
            raise CoverageError("isolated-lab-only test cases cannot start outside a lab")
        if new_state in NEEDS_REASON and not (reason and reason.strip()):
            raise CoverageError(f"{new_state.value} requires a reason")
        if new_state in NEEDS_EVIDENCE:
            if not evidence_ids:
                raise CoverageError(f"{new_state.value} requires at least one evidence id")
            for ev in evidence_ids:
                meta = self._evidence.get(project_id, ev)
                if meta is None or meta.engagement_id != engagement_id:
                    raise CoverageError(f"evidence {ev} not found in this engagement")
                if self._evidence.read_verified(project_id, ev) is None:
                    raise CoverageError(f"evidence {ev} failed integrity verification")
        prev = item.record
        record = CoverageRecord(
            project_id=project_id, engagement_id=engagement_id, feature_id=feature_id,
            test_case_id=case.id, test_case_version=case.version,
            test_case_digest=case.digest(), state=new_state,
            reason=(reason or None), evidence_ids=tuple(sorted(set(evidence_ids))),
            updated_by=actor.id, updated_at=utcnow(),
            requested_by=actor.id if new_state is S.PENDING_APPROVAL else (
                prev.requested_by if prev else None),
            approved_by=actor.id if approving else (
                prev.approved_by if prev and new_state is not S.PLANNED else None),
        )
        self._store.put(record)
        self._audit.append(
            actor=actor, action=AuditAction.COVERAGE_UPDATED, outcome=new_state.value,
            project_id=project_id, engagement_id=engagement_id,
            subject_id=f"{feature_id}:{case.id}",
            details={"from": current.value, "to": new_state.value,
                     "test_case_version": case.version, "evidence_ids": list(evidence_ids),
                     "reason": reason or ""},
        )
        return record

    def history(self, project_id: str, engagement_id: str, feature_id: str,
                test_case_id: str) -> list[CoverageRecord]:
        return self._store.history(project_id, engagement_id, feature_id, test_case_id)


def item_dict(i: CoverageItem) -> dict[str, Any]:
    tc = i.pair.test_case
    return {
        "test_case_id": tc.id, "test_case_version": tc.version, "title": tc.title,
        "objective_area": tc.objective_area, "applicability": i.pair.applicability.value,
        "unmet_prerequisites": list(i.pair.unmet), "approval_requirement":
        tc.approval_requirement.value, "review_method": tc.review_method.value,
        "state": i.state.value, "effective_state": i.effective_state.value,
        "stale_reason": i.stale_reason,
        "evidence_ids": list(i.record.evidence_ids) if i.record else [],
        "reason": i.record.reason if i.record else None,
        "updated_by": i.record.updated_by if i.record else None,
        "updated_at": i.record.updated_at.isoformat() if i.record else None,
    }
