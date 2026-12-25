/**
 * Activity feed classification and filtering (Phase 10.6).
 *
 * Categories and levels are derived only from fields the backend recorded on each
 * WorkflowEvent (agent, kind, status, evidence refs). Nothing is inferred beyond that.
 * Workflow events carry no severity, so the feed filters by *level*, derived from status.
 */
import type { AgentStatus, WorkflowEvent } from "./model.ts";

export type FeedCategory =
  | "assessment_started"
  | "scope_validated"
  | "inventory_processed"
  | "agent_scheduled"
  | "agent_started"
  | "task_completed"
  | "evidence_recorded"
  | "approval_requested"
  | "policy_blocked"
  | "agent_failed"
  | "verification_completed"
  | "report_generated"
  | "knowledge_retrieval"
  | "model_call"
  | "other";

export const CATEGORY_LABEL: Record<FeedCategory, string> = {
  assessment_started: "Assessment started",
  scope_validated: "Scope validated",
  inventory_processed: "Inventory processed",
  agent_scheduled: "Agent scheduled",
  agent_started: "Agent started",
  task_completed: "Task completed",
  evidence_recorded: "Evidence recorded",
  approval_requested: "Approval requested",
  policy_blocked: "Policy blocked",
  agent_failed: "Agent failed",
  verification_completed: "Verification completed",
  report_generated: "Report generated",
  knowledge_retrieval: "Knowledge retrieval",
  model_call: "Model call",
  other: "Other",
};

export type FeedLevel = "info" | "warning" | "error";

const ERROR: ReadonlySet<AgentStatus> = new Set(["failed", "denied"]);
const WARNING: ReadonlySet<AgentStatus> = new Set(["blocked", "awaiting_approval"]);

export function levelOf(e: WorkflowEvent): FeedLevel {
  if (ERROR.has(e.status) || e.error) return "error";
  if (WARNING.has(e.status)) return "warning";
  return "info";
}

/** First matching rule wins; outcome statuses (failed, denied, awaiting) take precedence. */
export function categoryOf(e: WorkflowEvent): FeedCategory {
  const k = e.kind;
  // Phase 11.1: sanitized model-call events (status, duration, tokens; never prompt text).
  if (k === "llm.call") return "model_call";
  if (e.status === "failed") return "agent_failed";
  if (e.status === "denied" || e.status === "blocked") return "policy_blocked";
  if (e.status === "awaiting_approval") return "approval_requested";
  if (k === "audit:knowledge.retrieval") return "knowledge_retrieval";
  if (k === "audit:engagement.registered" || (k === "audit:orchestrator.run" && e.status === "ready")) {
    return "assessment_started";
  }
  if (k === "audit:policy.decision" || k === "audit:approval.granted") return "scope_validated";
  if (k === "audit:recon.import") return "inventory_processed";
  if (k === "audit:review.wave" || k === "audit:orchestrator.plan") return "agent_scheduled";
  if (k === "node.started" || k === "review.started") return "agent_started";
  if (k === "audit:finding.verified" || k === "audit:finding.audit" || k === "audit:finding.review") {
    return "verification_completed";
  }
  if (k === "audit:report.generated") return "report_generated";
  if (k === "audit:finding.candidate" || (e.evidence_refs.length > 0 && e.status === "completed" && k.startsWith("audit:"))) {
    return "evidence_recorded";
  }
  if ((k === "node.finished" || k === "review.task") && e.status === "completed") return "task_completed";
  return "other";
}

export interface FeedFilter {
  agent: string; // "" = all
  level: FeedLevel | ""; // "" = all
  category: FeedCategory | ""; // "" = all
  /** Only events at or after this ISO time (inclusive); "" = no lower bound. */
  since: string;
  /** Hide the high-volume knowledge retrieval audit rows unless a category asks for them. */
  hideRetrievals: boolean;
}

export const DEFAULT_FILTER: FeedFilter = { agent: "", level: "", category: "", since: "", hideRetrievals: true };

export function filterFeed(events: readonly WorkflowEvent[], f: FeedFilter): WorkflowEvent[] {
  const since = f.since ? Date.parse(f.since) : Number.NaN;
  return events.filter((e) => {
    if (f.agent && e.agent_id !== f.agent) return false;
    if (f.level && levelOf(e) !== f.level) return false;
    const cat = categoryOf(e);
    if (f.category && cat !== f.category) return false;
    if (!f.category && f.hideRetrievals && cat === "knowledge_retrieval") return false;
    if (!Number.isNaN(since) && Date.parse(e.at) < since) return false;
    return true;
  });
}

/** Lower bound for a relative time window, measured back from the newest event (not the wall
 * clock), so recorded history and replays filter the same way. */
export function sinceFor(events: readonly WorkflowEvent[], windowMs: number | null): string {
  if (windowMs === null || events.length === 0) return "";
  const newest = Math.max(...events.map((e) => Date.parse(e.at)).filter((t) => !Number.isNaN(t)));
  return Number.isFinite(newest) ? new Date(newest - windowMs).toISOString() : "";
}
