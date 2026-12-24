"""Stateful LangGraph orchestrator (Phase 6).

Workflow (one iteration):
  validate_scope → plan → [dynamic task selection over a dependency DAG:
  inventory → normalize → map_features → retrieve_knowledge → recommend_tests →
  policy_review → await_approvals] → evaluate_observations → identify_gaps →
  replan (next iteration) | finalize

Guarantees enforced in code (never by the model):
* Every node first re-checks the immutable authorization reference (engagement id, version,
  pinned digest, window), the kill switch and cancellation, and the run step budget.
* Work happens only through existing governed services: inventory via the Recon Agent
  (policy + execution gate), follow-ups via the policy service; human approvals are
  recorded by humans (ApprovalService) and consumed at a LangGraph ``interrupt``.
* Planner output (rule-based or model-assisted) passes ``PlanValidator``: closed task
  kinds, analyst-supplied sources only, in-scope targets only, allowed capability only.
* State is JSON-only and checkpointed durably (SQLite saver) per run, so runs can be
  interrupted, resumed after a crash or restart, and cancelled.
* LangChain/LangSmith auto-tracing is force-disabled; tracing is an explicit, redacted,
  opt-in exporter (``tracing.py``).
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, TypedDict, cast
from urllib.parse import urlsplit

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.errors import GraphInterrupt
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from langsmith import tracing_context
from sqlalchemy import select

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import (
    ActionRequest,
    ApprovalRecord,
    DenyReason,
    RequestOrigin,
)
from secassess.contracts.common import (
    Principal,
    PrincipalKind,
    Role,
    canonical_json,
    new_id,
    sha256_hex,
    utcnow,
)
from secassess.contracts.engagement import EngagementStatus
from secassess.contracts.mapping import CoverageState
from secassess.contracts.orchestrator import (
    FINAL_RUN_STATES,
    TERMINAL_TASK_STATES,
    AuthorizationRef,
    FollowUpStatus,
    InventorySource,
    RunBudget,
    RunStatus,
    TaskKind,
    TaskState,
)
from secassess.contracts.recon import ObservationOrigin, ReconModule, ScopeStatus
from secassess.contracts.workflow import AgentStatus, Feedback
from secassess.coverage.service import CoverageService
from secassess.knowledge.grounding import GroundingService
from secassess.knowledge.hub import KnowledgeHub, Reader
from secassess.mapping.service import MappingService
from secassess.recon.agent import ImportStatus, ReconAgent
from secassess.recon.parsers import ImportFormat
from secassess.storage.db import Database
from secassess.storage.orm import OrchestratorInboxRow, OrchestratorRunRow
from secassess.wiring import Core
from secassess.workflow.events import (
    NODE_TEXT,
    TASK_STATE,
    Draft,
    Emitter,
    evidence_from,
    last_task_state,
    node_agent,
    null_emitter,
    summarize_counts,
)

from .planning import (
    PRIORITY,
    ModelComplete,
    PlanValidator,
    depends_on,
    initial_proposals,
    parse_model_proposals,
    replan_proposals,
    task_key,
)
from .prompt_builder import PromptBuilder, PromptBuildError
from .tracing import NullTracer, RunTracer

S_PLANNING, S_EXECUTING, S_COMPLETED = (AgentStatus.PLANNING, AgentStatus.EXECUTING,
                                        AgentStatus.COMPLETED)
S_AWAITING, S_FAILED, S_DENIED = (AgentStatus.AWAITING_APPROVAL, AgentStatus.FAILED,
                                  AgentStatus.DENIED)
FEEDBACK_REPLAN, FEEDBACK_ANALYST = Feedback.REPLAN, Feedback.ANALYST_INPUT

ORCHESTRATOR = Principal(id="agent.orchestrator", kind=PrincipalKind.AGENT,
                         roles=frozenset({Role.ANALYST}))
TASK_NODES = {k: k.value for k in TaskKind}


class RunState(TypedDict, total=False):
    run_id: str
    authz: dict[str, Any]
    requested_by: dict[str, Any]
    budget: dict[str, Any]
    options: dict[str, Any]
    sources: list[dict[str, Any]]
    status: str
    status_reason: str | None
    iteration: int
    steps: int
    task_seq: int
    tasks: list[dict[str, Any]]
    current_task: str | None
    plan_history: list[dict[str, Any]]
    prompt_manifests: list[dict[str, Any]]
    observations: dict[str, Any]
    features: list[dict[str, Any]]
    knowledge: dict[str, Any]
    recommendations: list[dict[str, Any]]
    follow_ups: list[dict[str, Any]]
    suggested_targets: list[str]
    adaptations: list[dict[str, Any]]
    gaps: list[dict[str, Any]]
    avoid_hosts: list[str]
    focus_areas: list[str]
    seen_obs_digest: str
    replan: list[str]


class OrchestratorError(ValueError):
    pass


class OrchestratorPermissionError(PermissionError):
    pass


def _gap(gaps_in: list[dict[str, Any]], kind: str, subject: str,
         detail: str) -> list[dict[str, Any]]:
    gaps = list(gaps_in)
    if not any(g["kind"] == kind and g["subject"] == subject for g in gaps):
        gaps.append({"kind": kind, "subject": subject, "detail": detail[:300]})
    return gaps


class Orchestrator:
    def __init__(
        self,
        *,
        db: Database,
        core: Core,
        recon: ReconAgent,
        mapping: MappingService,
        coverage: CoverageService,
        hub: KnowledgeHub,
        grounding: GroundingService,
        prompts: PromptBuilder,
        checkpoint_path: str,
        audit: AuditSink,
        clock: Callable[[], datetime] = utcnow,
        model: ModelComplete | None = None,
        tracer_factory: Callable[[AuthorizationRef], RunTracer] | None = None,
        approval_ttl: timedelta = timedelta(minutes=30),
        events: Emitter | None = None,
    ) -> None:
        self._db = db
        self._core = core
        self._recon = recon
        self._mapping = mapping
        self._coverage = coverage
        self._hub = hub
        self._grounding = grounding
        self._prompts = prompts
        self._audit = audit
        self.clock = clock
        self._model = model
        self._tracer_factory = tracer_factory
        self._approval_ttl = approval_ttl
        self._events: Emitter = events or null_emitter
        self._conn = sqlite3.connect(checkpoint_path, check_same_thread=False)
        self._saver = SqliteSaver(self._conn)
        self._graph = self._build().compile(checkpointer=self._saver)
        self._tracers: dict[str, RunTracer] = {}
        self._lock = threading.Lock()

    def close(self) -> None:
        self._conn.close()

    # ================================================================ graph wiring
    def _build(self) -> StateGraph[RunState]:
        g: StateGraph[RunState] = StateGraph(RunState)
        nodes: dict[str, Callable[[RunState], dict[str, Any]]] = {
            "validate_scope": self._validate_scope,
            "plan": self._plan,
            "select": self._select,
            TaskKind.INVENTORY.value: self._inventory,
            TaskKind.NORMALIZE.value: self._normalize,
            TaskKind.MAP_FEATURES.value: self._map_features,
            TaskKind.RETRIEVE_KNOWLEDGE.value: self._retrieve_knowledge,
            TaskKind.RECOMMEND_TESTS.value: self._recommend_tests,
            TaskKind.POLICY_REVIEW.value: self._policy_review,
            "await_approvals": self._await_approvals,
            "evaluate_observations": self._evaluate,
            "identify_gaps": self._identify_gaps,
            "finalize": self._finalize,
        }
        for name, fn in nodes.items():
            g.add_node(name, cast(Any, self._guard(name, fn)))
        g.add_edge(START, "validate_scope")

        def after(nxt: str) -> Callable[[RunState], str]:
            return lambda s: END if s.get("status") in FINAL_RUN_STATES else nxt

        g.add_conditional_edges("validate_scope", after("plan"))
        g.add_conditional_edges("plan", after("select"))
        g.add_conditional_edges("select", self._route_select)
        for k in TaskKind:
            nxt = "await_approvals" if k is TaskKind.POLICY_REVIEW else "select"
            g.add_conditional_edges(k.value, after(nxt))
        g.add_conditional_edges("await_approvals", after("select"))
        g.add_conditional_edges("evaluate_observations", after("identify_gaps"))
        g.add_conditional_edges("identify_gaps", self._route_gaps)
        g.add_edge("finalize", END)
        return g

    def _route_select(self, s: RunState) -> str:
        if s.get("status") in FINAL_RUN_STATES:
            return END
        cur = s.get("current_task")
        if not cur:
            return "evaluate_observations"
        task = next(t for t in s["tasks"] if t["id"] == cur)
        return str(TASK_NODES[TaskKind(task["kind"])])

    def _route_gaps(self, s: RunState) -> str:
        if s.get("status") in FINAL_RUN_STATES:
            return END
        if s.get("replan") and s["iteration"] < s["budget"]["max_iterations"]:
            return "plan"
        return "finalize"

    # ================================================================== guards
    def _stop(self, s: RunState) -> tuple[RunStatus, str] | None:
        cancel = self._core.cancellation
        authz = AuthorizationRef.model_validate(s["authz"])
        if cancel.killed:
            return RunStatus.CANCELLED, "kill_switch"
        if cancel.is_cancelled(authz.engagement_id, s["run_id"]) or self._cancel_flag(
                s["run_id"]):
            return RunStatus.CANCELLED, "cancelled"
        rec = self._core.engagements.get(authz.engagement_id)
        if (rec is None or rec.status is not EngagementStatus.APPROVED
                or rec.pinned_digest != authz.engagement_digest
                or rec.engagement.version != authz.engagement_version):
            return RunStatus.BLOCKED, "authorization reference no longer valid"
        now = self.clock()
        if not (rec.engagement.window_start <= now < rec.engagement.window_end):
            return RunStatus.BLOCKED, "outside the approved engagement window"
        return None

    def _guard(self, name: str, fn: Callable[[RunState], dict[str, Any]]
               ) -> Callable[[RunState], dict[str, Any]]:
        def node(s: RunState) -> dict[str, Any]:
            if s.get("status") in FINAL_RUN_STATES:
                return {}
            if name != "finalize":
                stop = self._stop(s)
                if stop is not None:
                    return self._finish(s, *stop)
            steps = s.get("steps", 0) + 1
            if steps > s["budget"]["max_steps"]:
                return self._finish(s, RunStatus.BLOCKED, "run step budget exhausted")
            if name != "finalize" and self._pause_flag(s["run_id"]):
                # Analyst pause: stop at this node boundary until a human resumes.
                self._audit_run(s, "paused", node=name)
                interrupt({"run_id": s["run_id"], "paused": True, "node": name})
            started = time.monotonic()
            self._node_event(s, name, None, None)
            try:
                out = fn(s)
            except GraphInterrupt:
                self._node_event(s, name, {}, started, interrupted=True)
                raise
            self._node_event(s, name, out, started)
            out.setdefault("steps", steps)
            self._tracer(s).node(name, {"iteration": s.get("iteration"),
                                        "task": s.get("current_task"), "steps": steps})
            return out

        return node

    def _node_event(self, s: RunState, name: str, out: dict[str, Any] | None,
                    started: float | None, interrupted: bool = False) -> None:
        """Explicit workflow telemetry for one graph node (never affects execution)."""
        agent = node_agent(name)
        if agent is None:
            return
        try:
            a = self._authz(s)
            task_id = s.get("current_task")

            def emit(status: AgentStatus, label: str, summary: str, kind: str,
                     **kw: Any) -> None:
                self._events(Draft(agent_id=agent, status=status, label=label,
                                   summary=summary, kind=kind, source="orchestrator",
                                   project_id=a.project_id, assessment_id=a.engagement_id,
                                   correlation_id=s["run_id"], task_id=task_id, **kw))
            text = NODE_TEXT.get(name, name)
            if out is None:
                active = S_PLANNING if agent == "orchestrator" else S_EXECUTING
                emit(active, "Planning" if active is S_PLANNING else "Executing", text,
                     "node.started")
                return
            ms = int((time.monotonic() - (started or time.monotonic())) * 1000)
            if interrupted:
                emit(S_AWAITING, "Awaiting human decision",
                     "Interrupted: follow-ups need a human approval or rejection",
                     "node.interrupted", duration_ms=ms, feedback=FEEDBACK_ANALYST)
                return
            if out.get("status") in FINAL_RUN_STATES:
                return  # the run-finish audit event carries the outcome
            task = last_task_state(out.get("tasks", []), task_id) if task_id else None
            if name in TASK_NODES.values() and task is not None:
                st, label = TASK_STATE.get(str(task.get("state")), TASK_STATE["done"])
                result = task.get("result") or {}
                summary = f"{text}: {task.get('reason') or ''}".strip()
                counts = summarize_counts(result)
                emit(st, label, summary + (f" ({counts})" if counts else ""), "node.finished",
                     duration_ms=ms, evidence_refs=evidence_from(result),
                     error=str(task.get("reason")) if st in {S_FAILED, S_DENIED} else None)
                return
            if agent == "orchestrator":
                done = "Plan ready" if name == "plan" else "Evaluation done"
                fb = FEEDBACK_REPLAN if out.get("replan") else None
                emit(S_EXECUTING, done, f"{text}: done", "node.finished", duration_ms=ms,
                     feedback=fb)
                return
            emit(S_COMPLETED, "Completed", f"{text}: done", "node.finished", duration_ms=ms)
        except Exception:  # telemetry never affects execution
            return

    def _finish(self, s: RunState, status: RunStatus, reason: str) -> dict[str, Any]:
        self._audit_run(s, f"finished:{status.value}", reason=reason)
        return {"status": status.value, "status_reason": reason, "current_task": None}

    # ================================================================== helpers
    def _authz(self, s: RunState) -> AuthorizationRef:
        return AuthorizationRef.model_validate(s["authz"])

    def _agent_reader(self, s: RunState) -> Reader:
        return Reader.agent(ORCHESTRATOR.id, self._authz(s).project_id)

    def _tracer(self, s: RunState) -> RunTracer:
        rid = s["run_id"]
        with self._lock:
            if rid not in self._tracers:
                self._tracers[rid] = (self._tracer_factory(self._authz(s))
                                      if self._tracer_factory else NullTracer())
            return self._tracers[rid]

    def _audit_run(self, s: RunState, outcome: str, **details: Any) -> None:
        a = self._authz(s)
        self._audit.append(actor=ORCHESTRATOR, action=AuditAction.ORCHESTRATOR_RUN,
                           outcome=outcome, project_id=a.project_id,
                           engagement_id=a.engagement_id, subject_id=s["run_id"],
                           details=details)

    def _set_task(self, s: RunState, task_id: str, state: TaskState, reason: str | None = None,
                  result: dict[str, Any] | None = None, attempts: int | None = None
                  ) -> list[dict[str, Any]]:
        tasks = [dict(t) for t in s["tasks"]]
        for t in tasks:
            if t["id"] == task_id:
                t["state"] = state.value
                t["reason"] = reason
                if result is not None:
                    t["result"] = result
                if attempts is not None:
                    t["attempts"] = attempts
                if state in TERMINAL_TASK_STATES:
                    a = self._authz(s)
                    self._audit.append(
                        actor=ORCHESTRATOR, action=AuditAction.ORCHESTRATOR_TASK,
                        outcome=state.value, project_id=a.project_id,
                        engagement_id=a.engagement_id, subject_id=f"{s['run_id']}:{task_id}",
                        details={"kind": t["kind"], "reason": reason or ""})
        return tasks

    def _task(self, s: RunState) -> dict[str, Any]:
        return next(t for t in s["tasks"] if t["id"] == s.get("current_task"))

    def _validator(self, s: RunState) -> PlanValidator:
        rec = self._core.engagements.get(self._authz(s).engagement_id)
        assert rec is not None
        return PlanValidator(rec.engagement, [x["id"] for x in s["sources"]],
                             s.get("avoid_hosts", []))

    # =================================================================== nodes
    def _validate_scope(self, s: RunState) -> dict[str, Any]:
        self._audit_run(s, "scope_validated", digest=self._authz(s).engagement_digest)
        return {"status": RunStatus.RUNNING.value}

    def _plan(self, s: RunState) -> dict[str, Any]:
        iteration = s.get("iteration", 0) + 1
        validator = self._validator(s)
        if iteration == 1:
            proposals = initial_proposals([x["id"] for x in s["sources"]])
            why = "initial plan"
        else:
            proposals = replan_proposals(s.get("replan", []))
            why = "replan: " + "; ".join(s.get("replan", []))
        manifests = list(s.get("prompt_manifests", []))
        suggested = list(s.get("suggested_targets", []))
        rejected: list[dict[str, Any]] = []
        try:
            env, manifest = self._prompts.build(
                role="orchestrator", task_kind=None, agent=self._agent_reader(s),
                state=self._state_summary(s), query=None)
            manifests.append({"iteration": iteration, **manifest.model_dump(mode="json")})
            self._audit_prompt(s, manifest.model_dump(mode="json"))
            if self._model is not None:
                for p in parse_model_proposals(self._model(env)):
                    spec, rej = validator.validate(p, iteration)
                    if rej is not None:
                        rejected.append(rej.model_dump(mode="json"))
                    elif spec is not None and spec.kind is TaskKind.POLICY_REVIEW and (
                        "target" in spec.inputs
                    ):
                        suggested.append(spec.inputs["target"])
                    elif spec is not None:
                        proposals.append({"kind": spec.kind.value, **{
                            k: v for k, v in spec.inputs.items() if k != "iteration"},
                            "rationale": f"model: {spec.rationale}"})
        except PromptBuildError as exc:
            rejected.append({"proposal": {}, "reason": f"prompt unavailable: {exc}"})
        tasks = [dict(t) for t in s.get("tasks", [])]
        keys = {t["key"] for t in tasks}
        seq = s.get("task_seq", 0)
        added, dupes = [], []
        for p in proposals:
            spec, rej = validator.validate(p, iteration)
            if rej is not None:
                rejected.append(rej.model_dump(mode="json"))
                continue
            assert spec is not None
            key = task_key(spec.kind, spec.inputs)
            if key in keys:
                dupes.append(key)
                continue
            seq += 1
            deps = [t["id"] for t in tasks if t["iteration"] == iteration
                    and TaskKind(t["kind"]) in depends_on(spec.kind)]
            tasks.append({"id": f"t{seq:03d}", "key": key, "kind": spec.kind.value,
                          "inputs": spec.inputs, "depends_on": deps, "state": "pending",
                          "attempts": 0, "reason": None, "result": {}, "iteration": iteration,
                          "rationale": spec.rationale})
            keys.add(key)
            added.append(f"t{seq:03d}")
        entry = {"iteration": iteration, "why": why, "added": added,
                 "duplicates_skipped": dupes, "rejected": rejected}
        a = self._authz(s)
        self._audit.append(actor=ORCHESTRATOR, action=AuditAction.ORCHESTRATOR_PLAN,
                           outcome=f"iteration_{iteration}", project_id=a.project_id,
                           engagement_id=a.engagement_id, subject_id=s["run_id"],
                           details={"added": len(added), "duplicates": len(dupes),
                                    "rejected": len(rejected), "why": why[:200]})
        return {"iteration": iteration, "tasks": tasks, "task_seq": seq, "replan": [],
                "plan_history": [*s.get("plan_history", []), entry],
                "prompt_manifests": manifests, "suggested_targets": suggested}

    def _select(self, s: RunState) -> dict[str, Any]:
        tasks = [dict(t) for t in s["tasks"]]
        by_id = {t["id"]: t for t in tasks}
        ready = [t for t in tasks if t["state"] == TaskState.PENDING.value
                 and all(by_id[d]["state"] in {x.value for x in TERMINAL_TASK_STATES}
                         for d in t["depends_on"])]
        ready.sort(key=lambda t: (PRIORITY[TaskKind(t["kind"])], t["id"]))
        return {"tasks": tasks, "current_task": ready[0]["id"] if ready else None}

    # ---------------------------------------------------------------- inventory
    def _inventory(self, s: RunState) -> dict[str, Any]:
        task = self._task(s)
        src = InventorySource.model_validate(
            next(x for x in s["sources"] if x["id"] == task["inputs"]["source_id"]))
        analyst = Principal.model_validate(s["requested_by"])
        authz = self._authz(s)
        res = self._recon.run_import(
            engagement_id=authz.engagement_id, requested_by=analyst,
            origin=ObservationOrigin(src.origin), source_label=src.source_label,
            fmt=ImportFormat(src.format), modules=list(ReconModule),
            content=src.content.encode("utf-8"))
        attempts = task["attempts"] + 1
        out: dict[str, Any] = {}
        if res.status is ImportStatus.COMPLETED:
            out["tasks"] = self._set_task(s, task["id"], TaskState.DONE, "imported", {
                "observations": len(res.observation_ids), "evidence_id": res.evidence_id,
                "decision_id": res.decision_id}, attempts)
        elif res.status is ImportStatus.FAILED and attempts < s["budget"]["max_attempts"]:
            out["tasks"] = self._set_task(s, task["id"], TaskState.PENDING,
                                          f"retrying after failure: {res.reasons}", None,
                                          attempts)
        elif res.status is ImportStatus.CANCELLED:
            return self._finish(s, RunStatus.CANCELLED, "inventory cancelled")
        else:
            state = TaskState.FAILED if res.status is ImportStatus.FAILED else TaskState.DENIED
            out["tasks"] = self._set_task(s, task["id"], state,
                                          ", ".join(res.reasons) or res.status.value,
                                          None, attempts)
            if "budget_exhausted" in res.reasons or res.status is (
                ImportStatus.BUDGET_EXHAUSTED
            ):
                out["gaps"] = _gap(s.get("gaps", []), "budget_exhausted", src.id,
                                   "engagement budget refused the import")
        return out

    # ---------------------------------------------------------------- normalize
    def _normalize(self, s: RunState) -> dict[str, Any]:
        a = self._authz(s)
        obs = self._recon.recorder.store.list(a.project_id, engagement_id=a.engagement_id)
        by_scope: dict[str, int] = {}
        for o in obs:
            by_scope[o.scope_status.value] = by_scope.get(o.scope_status.value, 0) + 1
        in_scope_urls = sorted({str(o.attributes["url"]) for o in obs
                                if o.scope_status is ScopeStatus.IN_SCOPE
                                and isinstance(o.attributes.get("url"), str)})[:200]
        digest = sha256_hex(canonical_json(sorted((o.id, o.sightings) for o in obs)))
        summary = {"total": len(obs), "by_scope": by_scope, "in_scope_urls": in_scope_urls,
                   "protective": self._protective(obs), "digest": digest,
                   "ids": sorted(o.id for o in obs)[:5000]}
        return {"observations": summary,
                "tasks": self._set_task(s, self._task(s)["id"], TaskState.DONE,
                                        f"{len(obs)} observations", {"total": len(obs)})}

    # ------------------------------------------------------------- map features
    def _map_features(self, s: RunState) -> dict[str, Any]:
        a = self._authz(s)
        g = self._mapping.graph(a.project_id, a.engagement_id)
        feats = [{"id": v.node.id, "label": v.node.label, "type": v.feature_type.value,
                  "endpoints": [e.label for e in v.endpoints][:20],
                  "auth": sorted({str(x["requirement"]) for x in v.auth})}
                 for v in self._mapping.features(g)]
        return {"features": feats,
                "tasks": self._set_task(s, self._task(s)["id"], TaskState.DONE,
                                        f"{len(feats)} features", {"features": len(feats)})}

    # ------------------------------------------------------- retrieve knowledge
    def _retrieve_knowledge(self, s: RunState) -> dict[str, Any]:
        reader = self._agent_reader(s)
        task = self._task(s)
        gaps = list(s.get("gaps", []))
        knowledge: dict[str, Any] = dict(s.get("knowledge", {}))
        if not self._hub.readable_collections(reader):
            gaps = _gap(gaps, "knowledge_missing", "*",
                        "no knowledge collection is assigned to the orchestrator")
            return {"gaps": gaps, "knowledge": knowledge,
                    "tasks": self._set_task(s, task["id"], TaskState.DONE,
                                            "no assigned knowledge", {"features": 0})}
        budget = s["budget"]["max_knowledge_chars"]
        manifests = list(s.get("prompt_manifests", []))
        for f in s.get("features", [])[:20]:
            query = f"{f['label']} {f['type'].replace('_', ' ')} security {' '.join(f['auth'])}"
            hits = self._hub.search(reader, query, top_k=3).hits
            knowledge[f["id"]] = [{"chunk_id": h.citation.chunk_id,
                                   "document": h.citation.document_title,
                                   "locator": h.citation.locator,
                                   "suspicious": list(h.suspicious_instructions)}
                                  for h in hits if not h.suspicious_instructions]
            if not knowledge[f["id"]]:
                gaps = _gap(gaps, "knowledge_missing_for_feature", f["id"],
                            f"no approved reference for {f['label']}")
        try:
            _env, manifest = self._prompts.build(
                role="orchestrator", task_kind=TaskKind.RETRIEVE_KNOWLEDGE, agent=reader,
                state={"features": s.get("features", [])},
                query=" ".join(f["label"] for f in s.get("features", [])[:10]),
                max_knowledge_chars=budget)
            manifests.append({"iteration": s["iteration"], **manifest.model_dump(mode="json")})
            self._audit_prompt(s, manifest.model_dump(mode="json"))
        except PromptBuildError:
            pass
        return {"knowledge": knowledge, "gaps": gaps, "prompt_manifests": manifests,
                "tasks": self._set_task(s, task["id"], TaskState.DONE,
                                        f"references for {sum(bool(v) for v in knowledge.values())}"
                                        f"/{len(knowledge)} features",
                                        {"features": len(knowledge)})}

    # --------------------------------------------------------- recommend tests
    def _recommend_tests(self, s: RunState) -> dict[str, Any]:
        a = self._authz(s)
        reader = self._agent_reader(s)
        focus = set(s.get("focus_areas", []))
        m = self._coverage.matrix(a.project_id, a.engagement_id)
        recs: list[dict[str, Any]] = []
        for fc in m.features:
            for item in fc.items:
                if item.effective_state is not CoverageState.NOT_ASSESSED:
                    continue
                tc = item.pair.test_case
                refs = self._grounding.references(reader, tc.id, limit=2)
                why = (f"{fc.view.node.label} ({fc.view.feature_type.value}) has "
                       f"{len(fc.view.endpoints)} observed endpoint(s)")
                if fc.view.auth:
                    why += "; auth: " + ", ".join(sorted({str(x["requirement"])
                                                          for x in fc.view.auth}))
                if item.pair.unmet:
                    why += "; unmet: " + "; ".join(item.pair.unmet)
                if refs:
                    why += "; sources: " + "; ".join(
                        f"{r.citation.document_title} [{r.citation.locator}]" for r in refs)
                recs.append({
                    "feature_id": fc.view.node.id, "feature": fc.view.node.label,
                    "test_case_id": tc.id, "title": tc.title,
                    "objective_area": tc.objective_area,
                    "applicability": item.pair.applicability.value,
                    "approval_requirement": tc.approval_requirement.value,
                    "references": [r.citation.chunk_id for r in refs], "rationale": why,
                    "priority": (0 if tc.objective_area in focus else 1,
                                 0 if item.pair.applicability.value == "applicable" else 1),
                })
        recs.sort(key=lambda r: (r["priority"], r["feature"], r["test_case_id"]))
        for r in recs:
            r["priority"] = list(r["priority"])
        return {"recommendations": recs[:60],
                "tasks": self._set_task(s, self._task(s)["id"], TaskState.DONE,
                                        f"{len(recs)} recommendations",
                                        {"recommendations": len(recs)})}

    # ------------------------------------------------------------ policy review
    def _policy_review(self, s: RunState) -> dict[str, Any]:
        a = self._authz(s)
        validator = self._validator(s)
        follow = [dict(f) for f in s.get("follow_ups", [])]
        known = {f["target"] for f in follow}
        obs = self._recon.recorder.store.list(a.project_id, engagement_id=a.engagement_id)
        proposals = self._recon.propose_followups(obs, limit=50)
        extra = [t for t in s.get("suggested_targets", []) if t not in known]
        limit = s["budget"]["max_follow_ups"]
        created = 0
        for req in proposals:
            if len([f for f in follow if f["status"] != "skipped"]) >= limit:
                break
            target = req.target or ""
            if target in known or validator.target_ok(target):
                continue
            known.add(target)
            follow.append(self._decide_new(req))
            created += 1
        for target in extra:
            if (len([f for f in follow if f["status"] != "skipped"]) >= limit
                    or target in known or validator.target_ok(target)):
                continue
            rec = self._core.engagements.get(a.engagement_id)
            assert rec is not None
            known.add(target)
            req = ActionRequest(
                request_id=new_id("req"), engagement_id=a.engagement_id,
                engagement_version=a.engagement_version, engagement_digest=a.engagement_digest,
                task_id=new_id("task"), capability_id="mapping.browser_snapshot",
                target=target, environment=rec.engagement.environment,
                requested_by=ORCHESTRATOR, origin=RequestOrigin.AGENT_PLAN,
                derived_from_untrusted=True)
            follow.append(self._decide_new(req))
            created += 1
        return {"follow_ups": follow, "suggested_targets": [],
                "tasks": self._set_task(s, self._task(s)["id"], TaskState.DONE,
                                        f"{created} follow-ups submitted to policy",
                                        {"submitted": created})}

    def _decide_new(self, req: ActionRequest) -> dict[str, Any]:
        d = self._core.policy.decide(req, now=self.clock())
        reasons = [r.value for r in d.reasons]
        if d.allowed:
            status = FollowUpStatus.APPROVED_FOR_ANALYST
        elif set(reasons) == {DenyReason.APPROVAL_REQUIRED.value}:
            status = FollowUpStatus.NEEDS_APPROVAL
        else:
            status = FollowUpStatus.DENIED
        return {"request_id": req.request_id, "request": req.model_dump(mode="json"),
                "target": req.target, "host": urlsplit(req.target or "").hostname,
                "status": status.value, "reasons": reasons, "decision_id": d.decision_id}

    def _await_approvals(self, s: RunState) -> dict[str, Any]:
        """Human-in-the-loop point. Approvals are signed records made by humans outside the
        graph (``approve``/``reject``); the graph only re-asks the policy service."""
        while True:
            follow, unresolved = self._resolve(s)
            if not unresolved:
                return {"follow_ups": follow}
            self._audit_run(s, "awaiting_approval", requests=unresolved)
            interrupt({"run_id": s["run_id"], "awaiting_approval": unresolved})

    def _resolve(self, s: RunState) -> tuple[list[dict[str, Any]], list[str]]:
        inbox = self._inbox(s["run_id"])
        avoid = set(s.get("avoid_hosts", []))
        follow, unresolved = [], []
        for f in (dict(x) for x in s.get("follow_ups", [])):
            if f["status"] == FollowUpStatus.NEEDS_APPROVAL.value:
                entry = inbox.get(f["request_id"])
                if f["host"] in avoid:
                    f["status"], f["reasons"] = FollowUpStatus.SKIPPED.value, [
                        "host under protective-control backoff"]
                elif entry is None:
                    unresolved.append(f["request_id"])
                elif entry["type"] == "reject":
                    f["status"], f["reasons"] = FollowUpStatus.REJECTED.value, [entry["reason"]]
                else:
                    req = ActionRequest.model_validate(f["request"])
                    rec = ApprovalRecord.model_validate(entry["record"])
                    d = self._core.policy.decide(req, [rec], now=self.clock())
                    f["decision_id"], f["reasons"] = d.decision_id, [r.value for r in d.reasons]
                    if d.allowed:
                        f["status"] = FollowUpStatus.APPROVED_FOR_ANALYST.value
                    elif DenyReason.APPROVAL_INVALID.value in f["reasons"]:
                        f["status"] = FollowUpStatus.STALE_APPROVAL.value
                    else:
                        f["status"] = FollowUpStatus.DENIED.value
            follow.append(f)
        return follow, unresolved

    # ------------------------------------------------------- evaluate / adapt
    def _evaluate(self, s: RunState) -> dict[str, Any]:
        a = self._authz(s)
        obs = s.get("observations", {})
        adaptations = list(s.get("adaptations", []))
        avoid = set(s.get("avoid_hosts", []))
        replan: list[str] = []
        focus = list(s.get("focus_areas", []))
        gaps = list(s.get("gaps", []))
        # 1) Protective controls observed -> stop follow-ups to that host (never evade).
        for p in obs.get("protective", []):
            host = p.get("host")
            if host and host not in avoid:
                avoid.add(host)
                adaptations.append({
                    "iteration": s["iteration"], "kind": "respect_protective_control",
                    "evidence": [p["observation_id"]],
                    "change": f"follow-ups to {host} suppressed", "reason": p["kind"]})
        follow = [dict(f) for f in s.get("follow_ups", [])]
        for f in follow:
            if f["host"] in avoid and f["status"] == FollowUpStatus.NEEDS_APPROVAL.value:
                f["status"], f["reasons"] = FollowUpStatus.SKIPPED.value, [
                    "host under protective-control backoff"]
        # 2) Authentication surface observed -> prioritise auth/session objectives.
        auth_feats = [f for f in s.get("features", [])
                      if f["type"] in {"login", "mfa"} or "authenticated_session" in f["auth"]]
        if auth_feats and "authentication" not in focus:
            focus += ["authentication", "session"]
            adaptations.append({
                "iteration": s["iteration"], "kind": "prioritise_objectives",
                "evidence": [f["id"] for f in auth_feats],
                "change": "authentication/session objectives ranked first",
                "reason": "login/MFA features or observed auth requirements"})
            replan.append("re-rank recommendations for observed authentication surface")
        # 3) Evidence that arrived during this iteration (e.g. the analyst executed an
        #    approved follow-up) -> re-derive features, knowledge and recommendations.
        live = self._recon.recorder.store.list(a.project_id, engagement_id=a.engagement_id)
        live_digest = sha256_hex(canonical_json(sorted((o.id, o.sightings) for o in live)))
        if obs and live_digest != obs.get("digest"):
            new_ids = sorted({o.id for o in live} - set(obs.get("ids", [])))[:20]
            replan.append("new observations arrived during the iteration")
            adaptations.append({
                "iteration": s["iteration"], "kind": "incorporate_new_evidence",
                "evidence": new_ids, "change": "replan to re-map and re-recommend",
                "reason": f"{len(live) - obs.get('total', 0)} new observation(s)"})
            for p in self._protective(live):
                if p["host"] and p["host"] not in avoid:
                    avoid.add(p["host"])
                    adaptations.append({
                        "iteration": s["iteration"], "kind": "respect_protective_control",
                        "evidence": [p["observation_id"]],
                        "change": f"follow-ups to {p['host']} suppressed", "reason": p["kind"]})
        # 4) Expired application sessions -> analyst must re-authenticate (never the agent).
        expired = [e for e in self._audit.events()
                   if e.action is AuditAction.BROWSER_SESSION
                   and e.outcome == "app_session_expired"
                   and e.engagement_id == a.engagement_id]
        if expired:
            gaps = _gap(gaps, "analyst_reauthentication_required", "browser",
                        "an application session expired; captures after it are unauthenticated")
            if not any(x["kind"] == "await_reauthentication" for x in adaptations):
                adaptations.append({
                    "iteration": s["iteration"], "kind": "await_reauthentication",
                    "evidence": [e.subject_id for e in expired[:5]],
                    "change": "no authenticated follow-ups until the analyst re-authenticates",
                    "reason": "app_session_expired"})
        return {"adaptations": adaptations, "avoid_hosts": sorted(avoid), "follow_ups": follow,
                "focus_areas": focus, "replan": replan, "gaps": gaps,
                "seen_obs_digest": obs.get("digest", "")}

    def _identify_gaps(self, s: RunState) -> dict[str, Any]:
        gaps = list(s.get("gaps", []))
        covered = {r["feature_id"] for r in s.get("recommendations", [])}
        for f in s.get("features", []):
            if f["id"] not in covered:
                gaps = _gap(gaps, "no_open_objectives", f["id"],
                            f"no unassessed catalog objective maps to {f['label']}")
        for f in s.get("follow_ups", []):
            if f["status"] in {"rejected", "denied", "stale_approval"}:
                gaps = _gap(gaps, f"follow_up_{f['status']}", f["request_id"],
                            f"{f['target']}: {', '.join(f['reasons'])}")
        return {"gaps": gaps}

    def _finalize(self, s: RunState) -> dict[str, Any]:
        if s.get("status") in FINAL_RUN_STATES:
            return {}
        tasks = s.get("tasks", [])
        inv = [t for t in tasks if t["kind"] == TaskKind.INVENTORY.value]
        in_scope = s.get("observations", {}).get("by_scope", {}).get("in_scope", 0)
        if inv and all(t["state"] == TaskState.DENIED.value for t in inv):
            if any(g["kind"] == "budget_exhausted" for g in s.get("gaps", [])):
                return self._finish(s, RunStatus.BLOCKED, "engagement budget exhausted")
            reasons = sorted({r for t in inv for r in str(t["reason"]).split(", ")})
            return self._finish(s, RunStatus.BLOCKED,
                                "inventory denied by policy: " + ", ".join(reasons))
        if in_scope == 0:
            return self._finish(s, RunStatus.INCONCLUSIVE, "no in-scope observations to assess")
        problems = [t for t in tasks if t["state"] in {"failed", "denied", "rejected",
                                                      "blocked"}]
        informational = {"no_open_objectives", "knowledge_missing_for_feature"}
        material_gaps = [g for g in s.get("gaps", []) if g["kind"] not in informational]
        if problems or material_gaps:
            reason = (f"{len(problems)} task(s) not done; gaps: "
                      + ", ".join(sorted({g['kind'] for g in material_gaps})))
            return self._finish(s, RunStatus.PARTIAL, reason)
        return self._finish(s, RunStatus.COMPLETED, "completion criteria met")

    # ================================================================ public API
    def _config(self, run_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": run_id}, "callbacks": []}

    def _invoke(self, payload: Any, run_id: str) -> None:
        with tracing_context(enabled=False):  # never auto-export via LangChain env vars
            self._graph.invoke(payload, self._config(run_id))

    def start(
        self, *, engagement_id: str, analyst: Principal, sources: list[InventorySource],
        budget: RunBudget | None = None, run_id: str | None = None,
    ) -> dict[str, Any]:
        if analyst.kind is not PrincipalKind.HUMAN or not analyst.has_role(Role.ANALYST):
            raise OrchestratorPermissionError("runs are started by human analysts")
        rec = self._core.engagements.get(engagement_id)
        if rec is None or rec.status is not EngagementStatus.APPROVED:
            raise OrchestratorError("engagement is not approved")
        run_id = run_id or new_id("run")
        with self._db.session() as sess:
            if sess.get(OrchestratorRunRow, run_id) is not None:
                raise OrchestratorError("duplicate run id")
        if len({x.id for x in sources}) != len(sources):
            raise OrchestratorError("duplicate inventory source ids")
        authz = AuthorizationRef(
            project_id=rec.engagement.project_id, engagement_id=rec.engagement.id,
            engagement_version=rec.engagement.version, engagement_digest=rec.pinned_digest,
            environment=rec.engagement.environment.value)
        state: RunState = {
            "run_id": run_id, "authz": authz.model_dump(mode="json"),
            "requested_by": analyst.model_dump(mode="json"),
            "budget": (budget or RunBudget()).model_dump(mode="json"), "options": {},
            "sources": [x.model_dump(mode="json") for x in sources],
            "status": RunStatus.RUNNING.value, "status_reason": None, "iteration": 0,
            "steps": 0, "task_seq": 0, "tasks": [], "current_task": None,
        }
        now = utcnow()
        with self._db.session() as sess:
            sess.add(OrchestratorRunRow(
                id=run_id, project_id=authz.project_id, engagement_id=authz.engagement_id,
                status=RunStatus.RUNNING.value, created_by=analyst.id, cancelled=False,
                summary_json={}, created_at=now, updated_at=now))
        self._audit_run(state, "started", sources=len(sources), digest=authz.engagement_digest)
        self._invoke(state, run_id)
        return self.view(run_id)

    def resume(self, run_id: str, actor: Principal) -> dict[str, Any]:
        if actor.kind is not PrincipalKind.HUMAN:
            raise OrchestratorPermissionError("only humans resume runs")
        snap = self._graph.get_state(self._config(run_id))
        if not snap.values:
            raise OrchestratorError("run not found")
        self._set_pause(run_id, False)
        self._audit_run(snap.values, "resumed", by=actor.id)  # type: ignore[arg-type]
        if snap.interrupts:
            self._invoke(Command(resume={"by": actor.id}), run_id)
        elif snap.next:
            self._invoke(None, run_id)  # crashed/stopped mid-run: continue from checkpoint
        return self.view(run_id)

    def pause(self, run_id: str, actor: Principal) -> dict[str, Any]:
        """Ask a running run to stop at its next node boundary. Humans only; the run
        continues only through ``resume`` (also human-only)."""
        if actor.kind is not PrincipalKind.HUMAN or not actor.has_role(Role.ANALYST):
            raise OrchestratorPermissionError("only human analysts pause runs")
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            if row is None:
                raise OrchestratorError("run not found")
            if row.status in {x.value for x in FINAL_RUN_STATES} or row.cancelled:
                raise OrchestratorError("run is already finished")
            if row.status in {RunStatus.AWAITING_APPROVAL.value, RunStatus.PAUSED.value}:
                raise OrchestratorError("run is not executing")
            row.paused = True
            project_id, engagement_id = row.project_id, row.engagement_id
        self._audit.append(actor=actor, action=AuditAction.ORCHESTRATOR_RUN,
                           outcome="pause_requested", project_id=project_id,
                           engagement_id=engagement_id, subject_id=run_id, details={})
        return {"run_id": run_id, "pause_requested": True}

    def _pending(self, run_id: str, request_id: str) -> tuple[RunState, ActionRequest]:
        snap = self._graph.get_state(self._config(run_id))
        s: RunState = snap.values  # type: ignore[assignment]
        f = next((x for x in s.get("follow_ups", []) if x["request_id"] == request_id), None)
        if f is None or f["status"] != FollowUpStatus.NEEDS_APPROVAL.value:
            raise OrchestratorError("no pending approval for this request")
        return s, ActionRequest.model_validate(f["request"])

    def approve(self, run_id: str, request_id: str, approver: Principal) -> ApprovalRecord:
        _, req = self._pending(run_id, request_id)
        record = self._core.approvals.approve(req, approver, ttl=self._approval_ttl,
                                              now=self.clock())
        self._put_inbox(run_id, request_id, "approve", approver.id,
                        {"record": record.model_dump(mode="json")})
        return record

    def reject(self, run_id: str, request_id: str, actor: Principal, reason: str) -> None:
        if actor.kind is not PrincipalKind.HUMAN or not actor.has_role(Role.ACTION_APPROVER):
            raise OrchestratorPermissionError("rejection needs a human action approver")
        s, _ = self._pending(run_id, request_id)
        self._put_inbox(run_id, request_id, "reject", actor.id, {"reason": reason[:300]})
        self._audit_run(s, "follow_up_rejected", request_id=request_id, by=actor.id)

    def cancel(self, run_id: str, actor: Principal) -> dict[str, Any]:
        if actor.kind is not PrincipalKind.HUMAN:
            raise OrchestratorPermissionError("only humans cancel runs")
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            if row is None:
                raise OrchestratorError("run not found")
            row.cancelled = True
        self._core.cancellation.cancel_task(run_id)
        snap = self._graph.get_state(self._config(run_id))
        if snap.next:  # paused or interrupted: let the guard finish it as CANCELLED
            if snap.interrupts:
                self._invoke(Command(resume={"by": actor.id, "cancel": True}), run_id)
            else:
                self._invoke(None, run_id)
        return self.view(run_id)

    # ---------------------------------------------------------------- storage
    def _pause_flag(self, run_id: str) -> bool:
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            return bool(row and row.paused)

    def _set_pause(self, run_id: str, value: bool) -> None:
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            if row is not None:
                row.paused = value

    def _cancel_flag(self, run_id: str) -> bool:
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            return bool(row and row.cancelled)

    def _put_inbox(self, run_id: str, request_id: str, kind: str, actor_id: str,
                   payload: dict[str, Any]) -> None:
        with self._db.session() as sess:
            sess.add(OrchestratorInboxRow(id=new_id("inb"), run_id=run_id,
                                          request_id=request_id, kind=kind, actor_id=actor_id,
                                          payload_json=payload, created_at=utcnow()))

    def _inbox(self, run_id: str) -> dict[str, dict[str, Any]]:
        with self._db.session() as sess:
            rows = sess.execute(select(OrchestratorInboxRow).where(
                OrchestratorInboxRow.run_id == run_id
            ).order_by(OrchestratorInboxRow.created_at)).scalars().all()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:  # latest decision per request wins
            out[r.request_id] = {"type": r.kind, **r.payload_json}
        return out

    def _audit_prompt(self, s: RunState, manifest: dict[str, Any]) -> None:
        a = self._authz(s)
        self._audit.append(actor=ORCHESTRATOR, action=AuditAction.PROMPT_BUILT,
                           outcome=manifest["task_kind"], project_id=a.project_id,
                           engagement_id=a.engagement_id, subject_id=s["run_id"],
                           details={"prompts": manifest["prompts"], "skills": manifest["skills"],
                                    "chunks": len(manifest["knowledge_chunks"]),
                                    "system_digest": manifest["system_digest"]})

    @staticmethod
    def _protective(obs: list[Any]) -> list[dict[str, Any]]:
        return [{"host": urlsplit(str(o.attributes.get("url") or
                                      o.attributes.get("origin") or "")).hostname,
                 "kind": o.kind, "observation_id": o.id}
                for o in obs if o.module is ReconModule.PROTECTIVE_CONTROLS
                and o.kind in {"rate_limit", "blocked_response"}]

    def _state_summary(self, s: RunState) -> dict[str, Any]:
        return {
            "iteration": s.get("iteration", 0),
            "observations": {k: v for k, v in s.get("observations", {}).items()
                             if k in {"total", "by_scope"}},
            "features": [{"label": f["label"], "type": f["type"]}
                         for f in s.get("features", [])][:30],
            "gaps": [g["kind"] for g in s.get("gaps", [])][:30],
            "adaptations": [x["kind"] for x in s.get("adaptations", [])],
            "candidate_targets": s.get("observations", {}).get("in_scope_urls", [])[:20],
        }

    def view(self, run_id: str) -> dict[str, Any]:
        snap = self._graph.get_state(self._config(run_id))
        s: dict[str, Any] = dict(snap.values or {})
        if not s:
            raise OrchestratorError("run not found")
        status = s.get("status", RunStatus.RUNNING.value)
        awaiting: list[str] = []
        if snap.interrupts and status not in FINAL_RUN_STATES:
            status = RunStatus.AWAITING_APPROVAL.value
            for it in snap.interrupts:
                if (it.value or {}).get("paused"):
                    status = RunStatus.PAUSED.value
                awaiting += list((it.value or {}).get("awaiting_approval", []))
        view = {
            "run_id": run_id, "status": status, "status_reason": s.get("status_reason"),
            "authz": s.get("authz"), "iteration": s.get("iteration", 0),
            "steps": s.get("steps", 0), "awaiting_approval": awaiting,
            "next": list(snap.next), "tasks": s.get("tasks", []),
            "plan_history": s.get("plan_history", []),
            "adaptations": s.get("adaptations", []), "gaps": s.get("gaps", []),
            "follow_ups": [{k: v for k, v in f.items() if k != "request"}
                           for f in s.get("follow_ups", [])],
            "recommendations": s.get("recommendations", []),
            "knowledge": s.get("knowledge", {}), "features": s.get("features", []),
            "prompt_manifests": s.get("prompt_manifests", []),
            "observations": {k: v for k, v in s.get("observations", {}).items()
                             if k not in {"in_scope_urls", "ids"}},
        }
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            if row is not None:
                row.status, row.updated_at = status, utcnow()
                row.summary_json = {"status": status, "iteration": view["iteration"],
                                    "tasks": len(view["tasks"]), "gaps": len(view["gaps"])}
        if status in FINAL_RUN_STATES:
            self._tracer(s).finish(status, view)  # type: ignore[arg-type]
        return view

    def list_runs(self, project_id: str, engagement_id: str) -> list[dict[str, Any]]:
        with self._db.session() as sess:
            rows = sess.execute(select(OrchestratorRunRow).where(
                OrchestratorRunRow.project_id == project_id,
                OrchestratorRunRow.engagement_id == engagement_id,
            ).order_by(OrchestratorRunRow.created_at)).scalars().all()
        return [{"run_id": r.id, "status": r.status, "created_by": r.created_by,
                 "created_at": r.created_at.isoformat(), "summary": r.summary_json}
                for r in rows]

    def run_project(self, run_id: str) -> str | None:
        with self._db.session() as sess:
            row = sess.get(OrchestratorRunRow, run_id)
            return row.project_id if row else None
