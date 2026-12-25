/**
 * Assessment journey (Phase 10.6 Command Center). Each step's state is derived from
 * recorded backend data only: the engagement overview counts and workflow node states.
 * A step without data is "not_started"; nothing is estimated or extrapolated.
 */
import type { Overview } from "../nethric/types.ts";
import { ACTIVE, ERROR_STATUSES, type AgentStatus, type WorkflowState } from "../workflow/model.ts";

export type StepState = "done" | "active" | "waiting" | "blocked" | "not_started";

export interface JourneyStep {
  id: string;
  label: string;
  state: StepState;
  detail: string;
}

const anyNode = (s: WorkflowState | null, pred: (id: string) => boolean, test: (st: AgentStatus) => boolean): boolean =>
  s ? Object.entries(s.nodes).some(([id, n]) => pred(id) && test(n.status)) : false;

/** Running and waiting states come from live node status; "done" needs recorded data. */
function nodeStep(s: WorkflowState | null, ids: (id: string) => boolean, hasData: boolean): StepState {
  if (anyNode(s, ids, (st) => ACTIVE.has(st))) return "active";
  if (anyNode(s, ids, (st) => st === "awaiting_approval")) return "waiting";
  if (hasData) return "done";
  if (anyNode(s, ids, (st) => ERROR_STATUSES.has(st) || st === "blocked")) return "blocked";
  return "not_started";
}

const n = (v: number, one: string, many = `${one}s`) => `${v} ${v === 1 ? one : many}`;

export function deriveJourney(ov: Overview | null, s: WorkflowState | null): JourneyStep[] {
  const has = ov !== null;
  const approved = ov?.engagement.status === "approved";
  const obs = ov?.observations.total ?? 0;
  const features = ov?.features ?? 0;
  const cands = Object.values(ov?.candidates ?? {}).reduce((a, b) => a + b, 0);
  const verified = (ov?.candidates.verified ?? 0) + (ov?.candidates.confirmed ?? 0);
  const confirmed = Object.values(ov?.findings ?? {}).reduce((a, b) => a + b, 0);
  const reports = ov?.reports ?? 0;
  const specialist = (id: string) => id.startsWith("specialist.") || id === "dispatch";
  const reviewed = anyNode(s, specialist, (st) => st === "completed");

  return [
    {
      id: "target",
      label: "Target",
      state: has ? "done" : "not_started",
      detail: has ? ov.engagement.name : "No assessment selected",
    },
    {
      id: "scope",
      label: "Scope & policy",
      state: !has ? "not_started" : approved ? "done" : "blocked",
      detail: !has ? "—" : approved ? `Pinned ${ov.engagement.digest.slice(0, 10)}…` : `Engagement ${ov.engagement.status}`,
    },
    {
      id: "recon",
      label: "Recon",
      state: nodeStep(s, (id) => id === "recon" || id === "browser", obs > 0),
      detail: obs > 0 ? n(obs, "observation") : "No observations",
    },
    {
      id: "map",
      label: "Feature map",
      state: nodeStep(s, (id) => id === "mapping", features > 0),
      detail: features > 0 ? n(features, "feature") : "No features mapped",
    },
    {
      id: "orchestrate",
      label: "Orchestrator",
      state: nodeStep(s, (id) => id === "orchestrator" || id === "planning" || id === "governance", (ov?.runs.length ?? 0) > 0),
      detail: ov && ov.runs.length > 0 ? `${n(ov.runs.length, "run")} · last ${ov.runs[ov.runs.length - 1].status}` : "No runs",
    },
    {
      id: "review",
      label: "Specialist review",
      state: nodeStep(s, specialist, cands > 0 || reviewed),
      detail: cands > 0 ? n(cands, "candidate") : reviewed ? "Reviewed · no candidates" : "Not run",
    },
    {
      id: "verify",
      label: "Verification",
      state: nodeStep(s, (id) => id === "verifier", verified > 0),
      detail: verified > 0 ? `${verified} verified` : "None verified",
    },
    {
      id: "audit",
      label: "Audit & review",
      state: nodeStep(s, (id) => id === "audit_engine" || id === "risk", confirmed > 0),
      detail: confirmed > 0 ? `${n(confirmed, "finding")} confirmed by a human` : "No confirmed findings",
    },
    {
      id: "report",
      label: "Report",
      state: nodeStep(s, (id) => id === "report", reports > 0),
      detail: reports > 0 ? n(reports, "DOCX report") : "Not generated",
    },
  ];
}
