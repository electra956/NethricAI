"""Bounded parallel review waves.

A wave is one approved action: an ``evidence.review`` ActionRequest from a human analyst,
decided by the policy service and executed through the ExecutionGate (capability must be
enabled by an admin, like every other handler). Inside it:

* specialist tasks are grouped into dependency levels (e.g. business logic after
  authorization and session) and each level runs in a thread pool of ``max_parallel``;
* shared budget: wall-clock deadline, task count and total candidates across the wave;
* per-task timeouts: a late result is discarded and the agent's ``should_stop`` is set;
* cancellation (kill switch, engagement/task cancellation) stops unstarted tasks and
  discards results of running ones;
* every result is validated (``RawResult``, extra fields forbidden) before any candidate
  is stored; candidates are then verified by the independent verifier.
Specialists have no tools and nothing here sends traffic or runs validation.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from secassess.audit.log import AuditSink
from secassess.contracts.assessment import ReviewTaskStatus, SpecialistDomain
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import ActionRequest, RequestOrigin, ResourceEstimate
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id
from secassess.contracts.observation import UntrustedContent
from secassess.contracts.recon import ScopeStatus
from secassess.contracts.task import TaskStatus
from secassess.contracts.workflow import AgentStatus, Feedback
from secassess.coverage.catalog_loader import baseline_catalog
from secassess.coverage.mapping import facts_for, map_feature
from secassess.evidence.integrity import EvidenceRecorder
from secassess.execution.gate import ExecutionContext
from secassess.knowledge.grounding import GroundingService
from secassess.knowledge.hub import Reader
from secassess.mapping.service import MappingService
from secassess.orchestrator.prompt_builder import PromptBuilder
from secassess.recon.store import ObservationStore
from secassess.wiring import Core
from secassess.workflow.catalog import specialist_node_id
from secassess.workflow.events import REVIEW_TASK, Draft, Emitter, null_emitter

from .findings import DOMAIN_AREAS, AuditUnavailableError, FindingService
from .impact import analyze
from .specialists import DEFAULT_AGENTS, RawResult, ReviewPacket, SpecialistAgent

CAPABILITY = "evidence.review"
D = SpecialistDomain
DEFAULT_DEPENDS: dict[SpecialistDomain, tuple[SpecialistDomain, ...]] = {
    D.BUSINESS_LOGIC: (D.AUTHORIZATION, D.SESSION),
    D.PRIVACY: (D.CONFIGURATION,),
}
RUNNER = Principal(id="svc.review_waves", kind=PrincipalKind.SYSTEM)


@dataclass(frozen=True)
class WaveBudget:
    max_parallel: int = 4
    task_timeout_s: float = 10.0
    max_seconds: float = 60.0
    max_tasks: int = 11
    max_candidates: int = 100

    def __post_init__(self) -> None:
        if not (1 <= self.max_parallel <= 8 and 0 < self.task_timeout_s <= 120
                and 0 < self.max_seconds <= 900 and 1 <= self.max_tasks <= 50
                and 0 <= self.max_candidates <= 500):
            raise ValueError("wave budget out of bounds")


def levels(domains: Sequence[SpecialistDomain],
           depends: dict[SpecialistDomain, tuple[SpecialistDomain, ...]]
           ) -> list[list[SpecialistDomain]]:
    remaining, done, out = list(domains), set(), []
    while remaining:
        level = [d for d in remaining
                 if all(x in done or x not in domains for x in depends.get(d, ()))]
        if not level:
            raise ValueError("dependency cycle between review tasks")
        out.append(level)
        done |= set(level)
        remaining = [d for d in remaining if d not in done]
    return out


class PacketBuilder:
    def __init__(self, *, mapping: MappingService, observations: ObservationStore,
                 evidence: EvidenceRecorder, grounding: GroundingService,
                 prompts: PromptBuilder) -> None:
        self._mapping = mapping
        self._obs = observations
        self._evidence = evidence
        self._grounding = grounding
        self._prompts = prompts

    def build(self, *, task_id: str, wave_id: str, domain: SpecialistDomain, agent_id: str,
              project_id: str, engagement_id: str, environment: str,
              should_stop: Callable[[], bool]) -> ReviewPacket:
        g = self._mapping.graph(project_id, engagement_id)
        views = self._mapping.features(g)
        verified: dict[str, bool] = {}

        def approved(refs: Sequence[str]) -> bool:
            for r in refs:
                if r not in verified:
                    verified[r] = self._evidence.read_verified(project_id, r) is not None
            return bool(refs) and all(verified[r] for r in refs)

        obs = [o for o in self._obs.list(project_id, engagement_id=engagement_id)
               if (o.scope_status is ScopeStatus.IN_SCOPE
                   or (o.kind == "js_reference" and o.scope_status in {
                       ScopeStatus.OUT_OF_SCOPE, ScopeStatus.BOUNDARY_DENIED}))
               and approved(o.evidence_refs)]
        catalog = baseline_catalog()
        expected: dict[str, dict[str, Any]] = {}
        for v in views:
            for pair in map_feature(facts_for(v, g), catalog):
                tc = pair.test_case
                if tc.objective_area not in DOMAIN_AREAS[domain]:
                    continue
                e = expected.setdefault(tc.id, {
                    "test_case_id": tc.id, "title": tc.title,
                    "expected_secure_behavior": list(tc.expected_secure_behavior),
                    "feature_ids": []})
                e["feature_ids"].append(v.node.id)
        reader = Reader.agent(agent_id, project_id)
        knowledge = [{"test_case_id": tcid, "document": r.citation.document_title,
                      "locator": r.citation.locator, "chunk_id": r.citation.chunk_id}
                     for tcid in list(expected)[:5]
                     for r in self._grounding.references(reader, tcid, limit=2)]
        skill = self._prompts._reviewed_skill("evidence-review")
        return ReviewPacket(
            task_id=task_id, wave_id=wave_id, domain=domain, project_id=project_id,
            engagement_id=engagement_id, environment=environment,
            features=[{"id": v.node.id, "label": v.node.label, "type": v.feature_type.value,
                       "endpoints": [e.label for e in v.endpoints],
                       "auth": sorted({str(a["requirement"]) for a in v.auth})} for v in views],
            observations=[{"id": o.id, "kind": o.kind, "module": o.module.value,
                           "subject": o.subject, "attributes": _reviewable(o.attributes),
                           "scope_status": o.scope_status.value,
                           "evidence_refs": list(o.evidence_refs)} for o in obs],
            expected=list(expected.values()),
            skills=(f"{skill['entry_id']}@{skill['version']}",) if skill else (),
            knowledge=knowledge,
            impact={v.node.id: analyze(g, [v.node.id]) for v in views},
            should_stop=should_stop,
        )


def _reviewable(attrs: Any) -> dict[str, Any]:
    """Attributes a specialist may reason over: contradicted ones are withheld (ADR-056);
    the names stay visible so the specialist can report missing evidence instead."""
    conflicted = attrs.get("conflicting_attributes")
    names = set(conflicted) if isinstance(conflicted, tuple) else set()
    return {k: v for k, v in attrs.items() if k not in names}


class ReviewWaveRunner:
    def __init__(self, *, core: Core, findings: FindingService, packets: PacketBuilder,
                 audit: AuditSink, agents: Sequence[SpecialistAgent] = DEFAULT_AGENTS,
                 events: Emitter | None = None) -> None:
        self._core = core
        self._findings = findings
        self._packets = packets
        self._audit = audit
        self.agents = {a.domain: a for a in agents}
        self._staged: dict[str, dict[str, Any]] = {}
        self._outcomes: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._events: Emitter = events or null_emitter
        self._durations: dict[tuple[str, str], int] = {}

    def _emit(self, d: SpecialistDomain, wave_id: str, project_id: str, engagement_id: str,
              status: AgentStatus, label: str, summary: str, **kw: Any) -> None:
        try:
            self._events(Draft(agent_id=specialist_node_id(d.value), status=status,
                               label=label, summary=summary, source="review_wave",
                               project_id=project_id, assessment_id=engagement_id,
                               correlation_id=wave_id, task_id=f"{wave_id}:{d.value}", **kw))
        except Exception:  # telemetry never affects execution
            return

    def _emit_final(self, d: SpecialistDomain, wave_id: str, project_id: str,
                    engagement_id: str, t: dict[str, Any]) -> None:
        st, label = REVIEW_TASK.get(t["status"], REVIEW_TASK["failed"])
        missing = list(t.get("missing_evidence") or [])
        with self._lock:
            ms = self._durations.pop((wave_id, d.value), None)
        summary = (f"{len(t['candidates'])} new candidate(s), {len(t['merged'])} merged; "
                   f"{len(missing)} missing-evidence note(s)")
        if t.get("reason"):
            summary += f". {t['reason']}"
        self._emit(d, wave_id, project_id, engagement_id, st, label, summary,
                   kind="review.task", duration_ms=ms,
                   evidence_refs=tuple(t["candidates"]) + tuple(t["merged"]),
                   error=t.get("reason") if st is AgentStatus.FAILED else None,
                   feedback=Feedback.MISSING_EVIDENCE if missing else None)

    def install(self, admin: Principal) -> None:
        self._core.gate.register_handler(CAPABILITY, self._handle, admin)

    # ------------------------------------------------------------------ entry
    def run(self, *, engagement_id: str, analyst: Principal,
            domains: Sequence[SpecialistDomain] | None = None,
            budget: WaveBudget | None = None,
            depends: dict[SpecialistDomain, tuple[SpecialistDomain, ...]] | None = None,
            ) -> dict[str, Any]:
        if analyst.kind is not PrincipalKind.HUMAN or not analyst.has_role(Role.ANALYST):
            raise PermissionError("review waves are started by human analysts")
        rec = self._core.engagements.get(engagement_id)
        if rec is None:
            raise LookupError("engagement not found")
        eng = rec.engagement
        task_id = new_id("task")
        req = ActionRequest(
            request_id=new_id("req"), engagement_id=eng.id, engagement_version=eng.version,
            engagement_digest=rec.pinned_digest, task_id=task_id, capability_id=CAPABILITY,
            target=None, environment=eng.environment, requested_by=analyst,
            origin=RequestOrigin.ANALYST, derived_from_untrusted=True,
            estimate=ResourceEstimate(requests=0, tokens=0, wall_seconds=0, tasks=1))
        decision = self._core.policy.decide(req)
        if not decision.allowed:
            return {"status": "denied", "reasons": [r.value for r in decision.reasons],
                    "decision_id": decision.decision_id, "tasks": []}
        with self._lock:
            self._staged[task_id] = {
                "domains": list(domains or self.agents), "budget": budget or WaveBudget(),
                "depends": depends if depends is not None else DEFAULT_DEPENDS,
                "analyst": analyst}
        try:
            result = self._core.gate.execute(req, decision)
        finally:
            with self._lock:
                self._staged.pop(task_id, None)
                outcome = self._outcomes.pop(task_id, None)
        if outcome is None:
            return {"status": result.status.value, "reasons": [result.reason],
                    "decision_id": decision.decision_id, "tasks": []}
        if result.status is TaskStatus.CANCELLED:
            outcome["status"] = "cancelled"
        outcome["decision_id"] = decision.decision_id
        return outcome

    # ---------------------------------------------------------------- handler
    def _handle(self, ctx: ExecutionContext) -> UntrustedContent:
        req = ctx.request
        with self._lock:
            staged = self._staged[req.task_id]
        rec = self._core.engagements.get(req.engagement_id)
        assert rec is not None
        eng = rec.engagement
        budget: WaveBudget = staged["budget"]
        domains = [D(d) for d in staged["domains"] if D(d) in self.agents]
        plan = levels(domains, staged["depends"])
        wave_id = new_id("wave")
        deadline = time.monotonic() + budget.max_seconds
        candidates_left = budget.max_candidates
        started = 0
        tasks: dict[SpecialistDomain, dict[str, Any]] = {}
        self._audit.append(actor=RUNNER, action=AuditAction.REVIEW_WAVE, outcome="started",
                           project_id=eng.project_id, engagement_id=eng.id, subject_id=wave_id,
                           details={"levels": [[d.value for d in lv] for lv in plan],
                                    "max_parallel": budget.max_parallel})
        pool = ThreadPoolExecutor(max_workers=budget.max_parallel,
                                  thread_name_prefix="review-wave")
        try:
            for level in plan:
                runnable = []
                for d in level:
                    deps = [x for x in staged["depends"].get(d, ()) if x in domains]
                    if any(tasks[x]["status"] != ReviewTaskStatus.COMPLETED.value for x in deps):
                        tasks[d] = self._task(d, ReviewTaskStatus.SKIPPED,
                                              "dependency not completed")
                    elif ctx.should_stop():
                        tasks[d] = self._task(d, ReviewTaskStatus.CANCELLED, "cancelled")
                    elif (time.monotonic() >= deadline or started >= budget.max_tasks
                          or candidates_left <= 0):
                        tasks[d] = self._task(d, ReviewTaskStatus.SKIPPED,
                                              "shared wave budget exhausted")
                    else:
                        runnable.append(d)
                        started += 1
                flags = {d: threading.Event() for d in runnable}
                futures = {
                    pool.submit(self._run_agent, d, wave_id, eng.project_id, eng.id,
                                eng.environment.value, flags[d], ctx.should_stop): d
                    for d in runnable}
                timeout = max(0.0, min(budget.task_timeout_s, deadline - time.monotonic()))
                done, pending = wait(futures, timeout=timeout, return_when=FIRST_EXCEPTION)
                if pending:  # FIRST_EXCEPTION may return early: wait out the rest of timeout
                    more, pending = wait(pending, timeout=max(
                        0.0, min(budget.task_timeout_s, deadline - time.monotonic())))
                    done |= more
                for f in pending:
                    d = futures[f]
                    flags[d].set()  # ask the agent to stop; its late result is discarded
                    tasks[d] = self._task(d, ReviewTaskStatus.TIMED_OUT,
                                          f"exceeded {budget.task_timeout_s}s")
                for f in done:
                    d = futures[f]
                    tasks[d], candidates_left = self._accept(
                        d, f, ctx, wave_id, eng.project_id, eng.id, candidates_left,
                        staged["analyst"])
                for d in level:
                    if d in tasks:
                        self._emit_final(d, wave_id, eng.project_id, eng.id, tasks[d])
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        for d, t in tasks.items():
            self._audit.append(actor=RUNNER, action=AuditAction.REVIEW_TASK,
                               outcome=t["status"], project_id=eng.project_id,
                               engagement_id=eng.id, subject_id=f"{wave_id}:{d.value}",
                               details={"reason": t["reason"] or "",
                                        "candidates": len(t["candidates"])})
        outcome = {
            "wave_id": wave_id, "status": "completed",
            "levels": [[d.value for d in lv] for lv in plan],
            "tasks": [tasks[d] for lv in plan for d in lv],
            "candidates_total": sum(len(t["candidates"]) for t in tasks.values()),
            "budget": {"max_parallel": budget.max_parallel, "max_tasks": budget.max_tasks,
                       "max_candidates": budget.max_candidates,
                       "candidates_left": candidates_left, "tasks_started": started},
        }
        self._audit.append(actor=RUNNER, action=AuditAction.REVIEW_WAVE, outcome="finished",
                           project_id=eng.project_id, engagement_id=eng.id, subject_id=wave_id,
                           details={"tasks": {d.value: t["status"] for d, t in tasks.items()}})
        with self._lock:
            self._outcomes[req.task_id] = outcome
        return UntrustedContent.of(json.dumps({"wave_id": wave_id}), "application/json")

    @staticmethod
    def _task(d: SpecialistDomain, status: ReviewTaskStatus, reason: str | None,
              **extra: Any) -> dict[str, Any]:
        return {"domain": d.value, "status": status.value, "reason": reason,
                "candidates": [], "merged": [], "missing_evidence": [], **extra}

    def _run_agent(self, d: SpecialistDomain, wave_id: str, project_id: str,
                   engagement_id: str, environment: str, flag: threading.Event,
                   stop: Callable[[], bool]) -> Any:
        agent = self.agents[d]
        started = time.monotonic()
        self._emit(d, wave_id, project_id, engagement_id, AgentStatus.EXECUTING, "Reviewing",
                   "Reviewing approved, verified evidence (no tools, no traffic)",
                   kind="review.started")
        try:
            packet = self._packets.build(
                task_id=new_id("rvt"), wave_id=wave_id, domain=d, agent_id=agent.agent_id,
                project_id=project_id, engagement_id=engagement_id, environment=environment,
                should_stop=lambda: flag.is_set() or stop())
            return agent.review(packet)
        finally:
            with self._lock:
                self._durations[(wave_id, d.value)] = int(
                    (time.monotonic() - started) * 1000)

    def _accept(self, d: SpecialistDomain, fut: Any, ctx: ExecutionContext, wave_id: str,
                project_id: str, engagement_id: str, left: int, analyst: Principal,
                ) -> tuple[dict[str, Any], int]:
        exc = fut.exception()
        if exc is not None:
            return self._task(d, ReviewTaskStatus.FAILED,
                              f"agent error: {type(exc).__name__}"), left
        if ctx.should_stop():
            return self._task(d, ReviewTaskStatus.CANCELLED, "cancelled; result discarded"), left
        try:
            result = RawResult.model_validate(fut.result())
        except ValidationError as e:
            bad = sorted({str(x["loc"][0]) for x in e.errors() if x["loc"]})
            return self._task(d, ReviewTaskStatus.INVALID,
                              f"result rejected (fields: {', '.join(bad)[:200]})"), left
        agent = self.agents[d]
        produced_by = Principal(id=agent.agent_id, kind=PrincipalKind.AGENT,
                                roles=frozenset({Role.ANALYST}))
        new: list[str] = []
        merged: list[str] = []
        note: str | None = None
        for raw in result.candidates:
            if left <= 0:
                note = "candidate budget exhausted; remaining candidates dropped"
                break
            try:
                cand, was_merged = self._findings.submit(
                    raw, project_id=project_id, engagement_id=engagement_id, domain=d,
                    produced_by=produced_by, task_id=ctx.request.task_id, wave_id=wave_id)
                self._findings.verify(project_id, cand.id)
            except AuditUnavailableError:
                return self._task(d, ReviewTaskStatus.FAILED,
                                  "audit log unavailable; candidates not recorded",
                                  candidates=new, merged=merged), left
            (merged if was_merged else new).append(cand.id)
            left -= 1
        _ = analyst
        return self._task(d, ReviewTaskStatus.COMPLETED, note, candidates=new, merged=merged,
                          missing_evidence=list(result.missing_evidence)), left
