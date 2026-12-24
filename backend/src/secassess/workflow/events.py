"""Workflow event store and the audit-log projection (Phase 10.5).

Two producers feed one ordered stream per project:

* **Explicit execution events** from the orchestrator graph (node started / finished with a
  measured duration) and the specialist review waves (task started / finished).
* **Projected audit events**: the hash-chained audit log notifies this store after each
  committed append, and a fixed, pure mapping turns relevant audit actions into workflow
  events (policy decisions, approvals, prompt manifests, verification, audit decisions,
  human review, reports ...).

Safety properties:
* Telemetry never blocks or breaks execution: every failure is swallowed and counted.
* Text is built only from known fields, passed through ``redact_text`` and size-bounded.
  No observation bodies, prompts, credentials, cookies or evidence content are stored.
* Events are scoped by ``project_id``; readers are checked by the API layer.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select

from secassess.contracts.audit import AuditAction, AuditEvent
from secassess.contracts.common import new_id, utcnow
from secassess.contracts.workflow import (
    ACTIVE_STATUSES,
    AgentStatus,
    Feedback,
    WorkflowEvent,
)
from secassess.security.redaction import redact_text
from secassess.storage.db import Database
from secassess.storage.orm import WorkflowEventRow

from .catalog import specialist_node_id

PROJECT_SCOPE = "project"  # assessment id for project-wide events (registries, models ...)
S = AgentStatus
MAX_REFS = 20


def _clip(text: str | None, n: int) -> str:
    clean = redact_text(str(text or ""))[0].replace("\n", " ").strip()
    return clean if len(clean) <= n else clean[: n - 1] + "…"


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


@dataclass(frozen=True)
class Draft:
    agent_id: str
    status: AgentStatus
    label: str
    summary: str
    kind: str
    source: str
    project_id: str | None = None
    assessment_id: str | None = None
    correlation_id: str | None = None
    task_id: str | None = None
    duration_ms: int | None = None
    evidence_refs: tuple[str, ...] = ()
    error: str | None = None
    feedback: Feedback | None = None
    audit_seq: int | None = None


@dataclass
class WorkflowEventStore:
    db: Database
    project_of: Callable[[str], str | None]  # engagement id -> project id
    clock: Callable[[], datetime] = utcnow
    dropped: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # --------------------------------------------------------------- writing
    def emit(self, draft: Draft) -> WorkflowEvent | None:
        """Persist one event. Never raises: telemetry must not affect execution."""
        try:
            return self._emit(draft)
        except Exception:
            self.dropped += 1
            return None

    def _emit(self, d: Draft) -> WorkflowEvent | None:
        assessment = d.assessment_id or PROJECT_SCOPE
        project = d.project_id or (self.project_of(assessment)
                                   if assessment != PROJECT_SCOPE else None)
        if not project:
            return None  # unattributable (e.g. global kill switch): not shown per project
        refs = tuple(_clip(r, 128) for r in d.evidence_refs if r)[:MAX_REFS]
        with self._lock, self.db.session() as sess:
            last = sess.execute(
                select(WorkflowEventRow).where(
                    WorkflowEventRow.project_id == project,
                    WorkflowEventRow.assessment_id == assessment,
                    WorkflowEventRow.agent_id == d.agent_id,
                ).order_by(desc(WorkflowEventRow.seq)).limit(1)).scalar_one_or_none()
            now = self.clock()
            duration = d.duration_ms
            if (duration is None and last is not None and d.status not in ACTIVE_STATUSES
                    and last.status in {s.value for s in ACTIVE_STATUSES}
                    and last.correlation_id == d.correlation_id):
                duration = max(0, int((_utc(now) - _utc(last.at)).total_seconds() * 1000))
            row = WorkflowEventRow(
                event_id=new_id("wfe"), at=now, project_id=project, assessment_id=assessment,
                correlation_id=_clip(d.correlation_id, 160) or None,
                agent_id=d.agent_id, task_id=_clip(d.task_id, 200) or None,
                kind=_clip(d.kind, 64), prev_status=last.status if last else None,
                status=d.status.value, label=_clip(d.label, 80) or d.status.value,
                summary=_clip(d.summary, 400), duration_ms=duration,
                evidence_refs_json=list(refs), error=_clip(d.error, 300) or None,
                feedback=d.feedback.value if d.feedback else None,
                source=_clip(d.source, 32), audit_seq=d.audit_seq)
            sess.add(row)
            sess.flush()
            return _to_event(row)

    def on_audit(self, ev: AuditEvent) -> None:
        """Audit-log listener: project the committed audit event, if it is relevant."""
        try:
            drafts = project_audit(ev)
        except Exception:
            self.dropped += 1
            return
        for d in drafts:
            self.emit(d)

    # --------------------------------------------------------------- reading
    def list(self, project_id: str, assessment_id: str, *, after: int = 0, limit: int = 500,
             correlation_id: str | None = None) -> list[WorkflowEvent]:
        with self.db.session() as sess:
            stmt = select(WorkflowEventRow).where(
                WorkflowEventRow.project_id == project_id,
                WorkflowEventRow.assessment_id.in_([assessment_id, PROJECT_SCOPE]),
                WorkflowEventRow.seq > after,
            )
            if correlation_id:
                stmt = stmt.where(WorkflowEventRow.correlation_id == correlation_id)
            rows = sess.execute(stmt.order_by(WorkflowEventRow.seq).limit(
                max(1, min(limit, 2000)))).scalars().all()
            return [_to_event(r) for r in rows]

    def state(self, project_id: str, assessment_id: str) -> dict[str, Any]:
        """Latest event per agent (what every node shows) plus counters for recovery."""
        with self.db.session() as sess:
            rows = sess.execute(select(WorkflowEventRow).where(
                WorkflowEventRow.project_id == project_id,
                WorkflowEventRow.assessment_id.in_([assessment_id, PROJECT_SCOPE]),
            ).order_by(WorkflowEventRow.seq)).scalars().all()
            latest: dict[str, WorkflowEventRow] = {}
            counts: dict[str, dict[str, int]] = {}
            for r in rows:
                latest[r.agent_id] = r
                c = counts.setdefault(r.agent_id, {"events": 0, "evidence_refs": 0,
                                                   "errors": 0})
                c["events"] += 1
                c["evidence_refs"] += len(r.evidence_refs_json or [])
                c["errors"] += 1 if r.status in {"failed", "denied"} else 0
            return {
                "last_seq": rows[-1].seq if rows else 0,
                "agents": {k: {"event": _to_event(v).model_dump(mode="json"),
                               **counts[k]} for k, v in latest.items()},
                "correlations": sorted({r.correlation_id for r in rows if r.correlation_id}),
                "dropped": self.dropped,
            }

    def last_seq(self, project_id: str) -> int:
        with self.db.session() as sess:
            row = sess.execute(select(WorkflowEventRow.seq).where(
                WorkflowEventRow.project_id == project_id
            ).order_by(desc(WorkflowEventRow.seq)).limit(1)).scalar_one_or_none()
            return int(row or 0)


def _to_event(r: WorkflowEventRow) -> WorkflowEvent:
    return WorkflowEvent(
        seq=r.seq, event_id=r.event_id, at=_utc(r.at), project_id=r.project_id,
        assessment_id=r.assessment_id, correlation_id=r.correlation_id, agent_id=r.agent_id,
        task_id=r.task_id, kind=r.kind,
        prev_status=AgentStatus(r.prev_status) if r.prev_status else None,
        status=AgentStatus(r.status), label=r.label, summary=r.summary,
        duration_ms=r.duration_ms, evidence_refs=tuple(r.evidence_refs_json or ()),
        error=r.error, feedback=Feedback(r.feedback) if r.feedback else None,
        source=r.source, audit_seq=r.audit_seq)


# ======================================================== audit projection (pure)
RUN_FINAL = {
    "completed": (S.COMPLETED, "Completed"),
    "partial": (S.COMPLETED, "Finished: partial (gaps recorded)"),
    "inconclusive": (S.BLOCKED, "Inconclusive"),
    "blocked": (S.BLOCKED, "Blocked"),
    "cancelled": (S.CANCELLED, "Cancelled"),
}
REVIEW_TASK = {
    "completed": (S.COMPLETED, "Review completed"),
    "timed_out": (S.FAILED, "Timed out"),
    "cancelled": (S.CANCELLED, "Cancelled"),
    "failed": (S.FAILED, "Failed"),
    "invalid": (S.FAILED, "Result rejected"),
    "skipped": (S.SKIPPED, "Skipped"),
}


def _d(ev: AuditEvent, agent: str, status: AgentStatus, label: str, summary: str,
       **kw: Any) -> Draft:
    return Draft(agent_id=agent, status=status, label=label, summary=summary,
                 kind=f"audit:{ev.action.value}", source="audit", project_id=ev.project_id,
                 assessment_id=ev.engagement_id, audit_seq=ev.seq, **kw)


def _strs(v: Any) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list | tuple) else []


def project_audit(ev: AuditEvent) -> list[Draft]:
    a, o, det = ev.action, ev.outcome, ev.details or {}
    subj = ev.subject_id or ""
    if a is AuditAction.ENGAGEMENT_REGISTERED:
        if o == "approved":
            return [_d(ev, "scope", S.COMPLETED, "Scope approved",
                       "Engagement scope approved and digest-pinned")]
        return [_d(ev, "scope", S.AWAITING_APPROVAL, "Awaiting scope approval",
                   "Engagement registered; a human engagement approver must approve it",
                   feedback=Feedback.ANALYST_INPUT)]
    if a is AuditAction.ENGAGEMENT_STATUS_CHANGED:
        return [_d(ev, "scope", S.COMPLETED if o == "approved" else S.BLOCKED,
                   f"Scope {o}", f"Engagement status changed to {o}")]
    if a is AuditAction.POLICY_DECISION:
        cap = str(det.get("capability", ""))
        reasons = _strs(det.get("reasons"))
        if o == "allow":
            return [_d(ev, "governance", S.COMPLETED, "Policy ALLOW",
                       f"{cap}: allowed (signed, single-use decision)", task_id=subj)]
        if o == "needs_approval":
            return [_d(ev, "governance", S.AWAITING_APPROVAL, "Human approval required",
                       f"{cap}: needs a human approval bound to the request digest",
                       task_id=subj, feedback=Feedback.ANALYST_INPUT)]
        return [_d(ev, "governance", S.DENIED, "Policy DENY", f"{cap}: denied",
                   task_id=subj, error=", ".join(reasons))]
    if a is AuditAction.APPROVAL_GRANTED:
        return [_d(ev, "governance", S.COMPLETED, "Human approval granted",
                   "Signed approval recorded for one request digest", task_id=subj)]
    if a is AuditAction.APPROVAL_REFUSED:
        return [_d(ev, "governance", S.DENIED, "Approval refused",
                   "Approval refused by the approval service", task_id=subj,
                   error=str(det.get("reason", ""))[:200] or None)]
    if a is AuditAction.EXECUTION_REFUSED:
        return [_d(ev, "governance", S.DENIED, "ExecutionGate refused",
                   "Execution refused by the gate", task_id=subj,
                   error=str(det.get("reason", ""))[:200] or o)]
    if a is AuditAction.RECON_IMPORT:
        status = {"completed": S.COMPLETED, "denied": S.DENIED,
                  "rejected": S.DENIED}.get(o, S.FAILED if o == "failed" else S.COMPLETED)
        return [_d(ev, "recon", status, f"Inventory import {o}",
                   f"Recon import {o}", task_id=subj,
                   evidence_refs=tuple(x for x in [str(det.get("evidence_id") or "")] if x))]
    if a is AuditAction.PROTECTIVE_CONTROL:
        return [_d(ev, "recon", S.COMPLETED, "Protective control observed",
                   "Protective control observed; follow-ups to that host are suppressed "
                   "(never evaded)")]
    if a is AuditAction.BROWSER_SESSION:
        st = {"requested": (S.AWAITING_APPROVAL, "Session requested"),
              "opened": (S.EXECUTING, "Session open"),
              "active": (S.EXECUTING, "Session active"),
              "field_filled": (S.EXECUTING, "Analyst filled a field"),
              "login_attested": (S.EXECUTING, "Analyst attested login"),
              "access_denied": (S.DENIED, "Access denied"),
              "app_session_expired": (S.BLOCKED, "Re-authentication required"),
              "expired": (S.COMPLETED, "Session expired"),
              "revoked": (S.COMPLETED, "Session closed"),
              "cancelled": (S.CANCELLED, "Session cancelled")}.get(o)
        if st is None:
            return []
        fb = Feedback.ANALYST_INPUT if o in {"requested", "app_session_expired"} else None
        return [_d(ev, "browser", st[0], st[1], f"Browser workspace: {st[1].lower()}",
                   correlation_id=subj, feedback=fb)]
    if a is AuditAction.KNOWLEDGE_RETRIEVAL:
        return [_d(ev, "rag", S.COMPLETED, "Retrieval",
                   f"Knowledge search: {int(det.get('hits', 0) or 0)} hit(s) from approved "
                   "collections")]
    if a is AuditAction.KNOWLEDGE_GRAPH:
        return [_d(ev, "graphrag", S.COMPLETED, f"Graph edge {o}",
                   f"Knowledge-graph edge ({det.get('kind', '')}) {o}")]
    if a is AuditAction.MEMORY:
        return [_d(ev, "memory", S.DENIED if o == "refused" else S.COMPLETED,
                   f"Memory {o}".replace("_", " "), f"Memory event: {o}".replace("_", " "))]
    if a is AuditAction.PROMPT_BUILT:
        prompts, skills = _strs(det.get("prompts")), _strs(det.get("skills"))
        out = [_d(ev, "prompts", S.COMPLETED, "Manifest built",
                  f"Prompt manifest for {o}: {len(prompts)} reviewed prompt(s), "
                  f"{int(det.get('chunks', 0) or 0)} knowledge chunk(s)",
                  correlation_id=subj)]
        if skills:
            out.append(_d(ev, "skills", S.COMPLETED, "Skills applied",
                          "Reviewed skills (guidance only): "
                          + ", ".join(s.split("#")[0] for s in skills[:6]),
                          correlation_id=subj))
        return out
    if a in {AuditAction.MODEL_TESTED, AuditAction.MODEL_INVOKED}:
        what = "Connection test" if a is AuditAction.MODEL_TESTED else "Gateway call"
        return [_d(ev, "model_gateway", S.COMPLETED if o == "ok" else S.FAILED,
                   f"{what} {o}", f"{what} {o} (gateway only; agents do not call models)")]
    if a is AuditAction.CAPABILITY_ENABLED:
        return [_d(ev, "tools", S.COMPLETED, "Capability enabled",
                   f"Admin enabled capability {subj}")]
    if a is AuditAction.ORCHESTRATOR_RUN:
        if o == "started":
            return [_d(ev, "orchestrator", S.READY, "Run initialized",
                       f"Run started with {int(det.get('sources', 0) or 0)} approved "
                       "source(s)", correlation_id=subj)]
        if o == "awaiting_approval":
            n = len(_strs(det.get("requests")))
            return [_d(ev, "orchestrator", S.AWAITING_APPROVAL, "Awaiting approval",
                       f"Interrupted: {n} follow-up(s) need a human decision",
                       correlation_id=subj, feedback=Feedback.ANALYST_INPUT)]
        if o == "paused":
            return [_d(ev, "orchestrator", S.BLOCKED, "Paused",
                       "Paused by an analyst at a node boundary", correlation_id=subj,
                       feedback=Feedback.ANALYST_INPUT)]
        if o == "resumed":
            return [_d(ev, "orchestrator", S.EXECUTING, "Resumed",
                       "Resumed by an analyst", correlation_id=subj)]
        if o == "follow_up_rejected":
            return [_d(ev, "governance", S.DENIED, "Follow-up rejected",
                       "A human rejected a proposed follow-up", correlation_id=subj)]
        if o.startswith("finished:"):
            fin, label = RUN_FINAL.get(o.split(":", 1)[1], (S.COMPLETED, "Finished"))
            reason = str(det.get("reason", ""))
            return [_d(ev, "orchestrator", fin, label, f"Run finished: {reason}",
                       correlation_id=subj,
                       error=reason if fin in {S.BLOCKED, S.FAILED} else None)]
        return []
    if a is AuditAction.ORCHESTRATOR_PLAN:
        it = o.removeprefix("iteration_")
        replan = it not in {"1", ""}
        return [_d(ev, "orchestrator", S.PLANNING, f"Plan iteration {it}",
                   f"Plan: +{det.get('added', 0)} task(s), {det.get('rejected', 0)} proposal(s) "
                   f"rejected by the validator. {det.get('why', '')!s}",
                   correlation_id=subj, feedback=Feedback.REPLAN if replan else None)]
    if a is AuditAction.REVIEW_WAVE:
        if o == "started":
            lv = det.get("levels") or []
            return [_d(ev, "dispatch", S.EXECUTING, "Review wave started",
                       f"{sum(len(x) for x in lv)} specialist task(s) in {len(lv)} level(s), "
                       f"max {det.get('max_parallel', '?')} in parallel", correlation_id=subj)]
        tasks = det.get("tasks") or {}
        done = sum(1 for v in tasks.values() if v == "completed")
        return [_d(ev, "dispatch", S.COMPLETED, "Review wave finished",
                   f"{done}/{len(tasks)} specialist task(s) completed", correlation_id=subj)]
    if a is AuditAction.FINDING_CANDIDATE and o == "submitted":
        dom = str(det.get("domain", ""))
        if not dom:
            return []
        return [_d(ev, specialist_node_id(dom), S.EXECUTING, "Candidate submitted",
                   "Candidate proposed (unconfirmed; needs verification, audit and human "
                   "review)", evidence_refs=(subj,))]
    if a is AuditAction.FINDING_VERIFIED:
        failed = _strs(det.get("failed"))
        missing = bool({"sufficiency", "support"} & set(failed))
        label = "Candidate verified" if o == "verified" else "Candidate rejected"
        return [_d(ev, "verifier", S.COMPLETED, label,
                   f"8 checks run; {len(failed)} failed" + (f": {', '.join(failed)}"
                                                           if failed else ""),
                   evidence_refs=(subj, str(det.get("report_id", ""))),
                   feedback=Feedback.MISSING_EVIDENCE if missing else None)]
    if a is AuditAction.FINDING_AUDIT:
        cand = subj.split(":", 1)[0]
        return [_d(ev, "audit_engine", S.COMPLETED, f"Audit: {o}".replace("_", " "),
                   f"Independent audit decision: {o}".replace("_", " "),
                   evidence_refs=(cand,),
                   feedback=Feedback.MISSING_EVIDENCE if o == "needs_more_evidence" else None)]
    if a is AuditAction.FINDING_REVIEW:
        return [_d(ev, "risk", S.COMPLETED, f"Human review: {o}",
                   f"Independent human review {o}; severity {det.get('severity', 'n/a')} "
                   "within the impact ceiling", evidence_refs=(subj,))]
    if a is AuditAction.REPORT_GENERATED:
        sha = str(det.get("sha256", ""))[:12]
        return [_d(ev, "report", S.COMPLETED, "Report generated",
                   f"Word report generated (sha256 {sha}…; byte integrity only)",
                   evidence_refs=(subj,))]
    return []


def node_agent(node: str) -> str | None:
    """Orchestrator graph node -> workflow node id (None: not shown)."""
    return {
        "validate_scope": "scope", "plan": "orchestrator", "inventory": "recon",
        "normalize": "recon", "map_features": "mapping", "retrieve_knowledge": "rag",
        "recommend_tests": "planning", "policy_review": "governance",
        "await_approvals": "governance", "evaluate_observations": "orchestrator",
        "identify_gaps": "orchestrator",
    }.get(node)


NODE_TEXT = {
    "validate_scope": "Re-validating the authorization reference (scope, digest, window)",
    "plan": "Rule-based planning over a closed set of task kinds",
    "inventory": "Importing an analyst-supplied inventory source via policy + gate",
    "normalize": "Normalizing stored observations by scope",
    "map_features": "Building the application map from verified observations",
    "retrieve_knowledge": "Retrieving approved knowledge references per feature",
    "recommend_tests": "Recommending unassessed catalog objectives",
    "policy_review": "Submitting follow-up proposals to the policy service",
    "await_approvals": "Checking for human approval decisions",
    "evaluate_observations": "Evaluating observations and adapting the plan",
    "identify_gaps": "Identifying evidence and coverage gaps",
}

TASK_STATE = {
    "done": (S.COMPLETED, "Completed"), "failed": (S.FAILED, "Failed"),
    "denied": (S.DENIED, "Denied by policy"), "rejected": (S.DENIED, "Rejected by a human"),
    "skipped": (S.SKIPPED, "Skipped"), "blocked": (S.BLOCKED, "Blocked"),
    "pending": (S.QUEUED, "Retrying"),
}


def evidence_from(result: dict[str, Any]) -> tuple[str, ...]:
    return tuple(str(result[k]) for k in ("evidence_id", "decision_id")
                 if isinstance(result.get(k), str))


def ids(values: Iterable[Any]) -> tuple[str, ...]:
    return tuple(str(v) for v in values if v)[:MAX_REFS]


def summarize_counts(result: dict[str, Any]) -> str:
    parts = [f"{k}={v}" for k, v in result.items() if isinstance(v, int)]
    return ", ".join(parts)


Emitter = Callable[[Draft], object]


def null_emitter(_: Draft) -> None:
    return None


def last_task_state(tasks: Sequence[dict[str, Any]], task_id: str | None
                    ) -> dict[str, Any] | None:
    return next((t for t in tasks if t.get("id") == task_id), None)
