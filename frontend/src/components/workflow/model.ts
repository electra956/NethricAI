/**
 * Live workflow visualizer: pure state model (Phase 10.5).
 *
 * The diagram, the edges and the activity feed are all derived from one ordered list of
 * backend workflow events. `applyEvent` is the only way state changes, so live streaming,
 * refresh recovery and replay go through exactly the same code path. Nothing here uses
 * timers or invents activity.
 */

export type AgentStatus =
  | "idle"
  | "queued"
  | "unavailable"
  | "skipped"
  | "cancelled"
  | "ready"
  | "planning"
  | "executing"
  | "completed"
  | "awaiting_approval"
  | "blocked"
  | "failed"
  | "denied";

export type Feedback = "replan" | "missing_evidence" | "analyst_input";
export type Maturity = "operational" | "experimental" | "planned" | "disabled" | "unavailable";

export interface WorkflowEvent {
  seq: number;
  event_id: string;
  at: string;
  project_id: string;
  assessment_id: string;
  correlation_id: string | null;
  agent_id: string;
  task_id: string | null;
  kind: string;
  prev_status: AgentStatus | null;
  status: AgentStatus;
  label: string;
  summary: string;
  duration_ms: number | null;
  evidence_refs: string[];
  error: string | null;
  feedback: Feedback | null;
  source: string;
  audit_seq: number | null;
}

export interface ArchNode {
  id: string;
  name: string;
  group: "pipeline" | "support" | "dispatch" | "specialist";
  icon: string;
  responsibility: string;
  implementation: string[];
  maturity: Maturity;
  maturity_note: string;
  capabilities: Array<{ id: string; enabled: boolean }>;
  skills: string[];
  model: string;
  order: number;
  domain?: string;
  produces_candidates?: boolean;
}

export interface ArchEdge {
  id: string;
  source: string;
  target: string;
  kind: "flow" | "support" | "branch" | "merge" | "feedback";
  label: string;
  feedback: Feedback | null;
}

export interface Architecture {
  release: string;
  nodes: ArchNode[];
  edges: ArchEdge[];
  lab_validation: { active_validation_enabled: boolean; note: string };
  notes: string[];
}

export type Tone = "gray" | "blue" | "violet" | "cyan" | "green" | "amber" | "red";

export const TONE_HEX: Record<Tone, string> = {
  gray: "#64748B",
  blue: "#38BDF8",
  violet: "#7D5CFF",
  cyan: "#22D3EE",
  green: "#00E5A0",
  amber: "#F59E0B",
  red: "#EF4444",
};

export const STATUS_META: Record<AgentStatus, { label: string; tone: Tone }> = {
  idle: { label: "Idle", tone: "gray" },
  queued: { label: "Queued", tone: "gray" },
  unavailable: { label: "Unavailable", tone: "gray" },
  skipped: { label: "Skipped", tone: "gray" },
  cancelled: { label: "Cancelled", tone: "gray" },
  ready: { label: "Ready", tone: "blue" },
  planning: { label: "Planning", tone: "violet" },
  executing: { label: "Executing", tone: "cyan" },
  completed: { label: "Completed", tone: "green" },
  awaiting_approval: { label: "Awaiting approval", tone: "amber" },
  blocked: { label: "Blocked", tone: "amber" },
  failed: { label: "Failed", tone: "red" },
  denied: { label: "Denied", tone: "red" },
};

export const MATURITY_META: Record<Maturity, { label: string; tone: Tone }> = {
  operational: { label: "Operational", tone: "green" },
  experimental: { label: "Experimental", tone: "violet" },
  planned: { label: "Planned", tone: "gray" },
  disabled: { label: "Disabled", tone: "amber" },
  unavailable: { label: "Unavailable", tone: "gray" },
};

export const ACTIVE: ReadonlySet<AgentStatus> = new Set(["planning", "executing"]);
const NOT_PARTICIPATED: ReadonlySet<AgentStatus> = new Set(["idle", "unavailable"]);
export const ERROR_STATUSES: ReadonlySet<AgentStatus> = new Set(["failed", "denied"]);
const SETTLED: ReadonlySet<AgentStatus> = new Set(["completed", "skipped", "cancelled"]);
export const FEED_LIMIT = 2000;

export interface NodeRuntime {
  status: AgentStatus;
  prevStatus: AgentStatus | null;
  label: string;
  summary: string;
  last: WorkflowEvent | null;
  events: number;
  errors: number;
  evidence: string[];
  lastDurationMs: number | null;
  totalDurationMs: number;
}

export interface WorkflowState {
  nodes: Record<string, NodeRuntime>;
  lastSeq: number;
  latest: WorkflowEvent | null;
  feed: WorkflowEvent[];
}

function baseRuntime(n: ArchNode): NodeRuntime {
  const off = n.maturity === "unavailable" || n.maturity === "disabled" || n.maturity === "planned";
  return {
    status: off ? "unavailable" : "idle",
    prevStatus: null,
    label: off ? MATURITY_META[n.maturity].label : "Idle",
    summary: off ? n.maturity_note : "No recorded activity in this assessment",
    last: null,
    events: 0,
    errors: 0,
    evidence: [],
    lastDurationMs: null,
    totalDurationMs: 0,
  };
}

export function initialState(arch: Architecture): WorkflowState {
  const nodes: Record<string, NodeRuntime> = {};
  for (const n of arch.nodes) nodes[n.id] = baseRuntime(n);
  return { nodes, lastSeq: 0, latest: null, feed: [] };
}

/** Apply one backend event. Idempotent: events at or below `lastSeq` are ignored. */
export function applyEvent(state: WorkflowState, ev: WorkflowEvent): WorkflowState {
  if (ev.seq <= state.lastSeq) return state;
  const prev = state.nodes[ev.agent_id];
  const feed = state.feed.length >= FEED_LIMIT ? [...state.feed.slice(1), ev] : [...state.feed, ev];
  if (!prev) return { ...state, lastSeq: ev.seq, latest: ev, feed }; // unknown node: feed only
  const evidence = prev.evidence.slice();
  for (const r of ev.evidence_refs) if (!evidence.includes(r)) evidence.push(r);
  const node: NodeRuntime = {
    status: ev.status,
    prevStatus: prev.status,
    label: ev.label,
    summary: ev.summary,
    last: ev,
    events: prev.events + 1,
    errors: prev.errors + (ERROR_STATUSES.has(ev.status) ? 1 : 0),
    evidence: evidence.slice(-200),
    lastDurationMs: ev.duration_ms ?? (ACTIVE.has(ev.status) ? null : prev.lastDurationMs),
    totalDurationMs: prev.totalDurationMs + (ev.duration_ms ?? 0),
  };
  return { nodes: { ...state.nodes, [ev.agent_id]: node }, lastSeq: ev.seq, latest: ev, feed };
}

export function applyEvents(state: WorkflowState, events: readonly WorkflowEvent[]): WorkflowState {
  let s = state;
  for (const ev of [...events].sort((a, b) => a.seq - b.seq)) s = applyEvent(s, ev);
  return s;
}

export type EdgeActivity = "active" | "traversed" | "idle";

/**
 * Edge appearance is a pure function of node state and the latest event:
 * - active (animated): the target is planning/executing and the source took part, or the
 *   latest event landed on the target (a transition), or a supporting component just acted,
 *   or a feedback condition is currently in effect;
 * - traversed: both ends finished work in this assessment;
 * - idle: otherwise (never animated).
 */
export function edgeActivity(e: ArchEdge, s: WorkflowState): EdgeActivity {
  const src = s.nodes[e.source];
  const dst = s.nodes[e.target];
  if (!src || !dst) return "idle";
  const latest = s.latest;
  const participated = !NOT_PARTICIPATED.has(src.status);
  if (e.kind === "feedback") {
    const holders = Object.values(s.nodes).filter((n) => n.last !== null && n.last.feedback === e.feedback);
    const ongoing = holders.some(
      (n) => !SETTLED.has(n.status) || (latest !== null && latest.event_id === n.last?.event_id),
    );
    if (ongoing) return "active";
    return holders.length > 0 ? "traversed" : "idle";
  }
  if (e.kind === "support") {
    if (latest && latest.agent_id === e.source) return "active";
    return participated && dst.status !== "idle" ? "traversed" : "idle";
  }
  if (ACTIVE.has(dst.status) && participated) return "active";
  // One-shot transition into a node that reports a single terminal event (verifier, audit,
  // report ...). The end of an executing period is shown as completion, not animation.
  const oneShot = dst.prevStatus === null || !ACTIVE.has(dst.prevStatus);
  if (latest && latest.agent_id === e.target && oneShot && participated && (e.kind !== "merge" || src.evidence.length > 0)) {
    return "active";
  }
  if (participated && !NOT_PARTICIPATED.has(dst.status)) return "traversed";
  return "idle";
}

export function statusText(n: NodeRuntime): string {
  const meta = STATUS_META[n.status];
  return n.label && n.label !== meta.label ? `${meta.label} · ${n.label}` : meta.label;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`;
}

export function formatClock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false });
}

/** Overall assessment execution status for the toolbar, from node state only. */
export function overallStatus(s: WorkflowState): { status: AgentStatus; text: string } {
  const orch = s.nodes["orchestrator"];
  const anyActive = Object.values(s.nodes).some((n) => ACTIVE.has(n.status));
  if (anyActive) return { status: "executing", text: "Executing" };
  const awaiting = Object.values(s.nodes).some((n) => n.status === "awaiting_approval");
  if (awaiting) return { status: "awaiting_approval", text: "Awaiting human decision" };
  if (orch && orch.last) return { status: orch.status, text: statusText(orch) };
  if (s.lastSeq === 0) return { status: "idle", text: "No recorded activity" };
  return { status: "completed", text: "Idle · history recorded" };
}

/* ------------------------------------------------------------------- layout */

export const NODE_W = 250;
export const NODE_H = 128;

export function layout(arch: Architecture): Record<string, { x: number; y: number }> {
  const pos: Record<string, { x: number; y: number }> = {};
  const X = 560;
  const fixed: Record<string, [number, number]> = {
    scope: [X, 0],
    governance: [X, 180],
    orchestrator: [X, 360],
    recon: [X, 560],
    browser: [X + 330, 690],
    mapping: [X, 800],
    planning: [X, 980],
    dispatch: [X, 1160],
    verifier: [X, 1620],
    audit_engine: [X, 1800],
    risk: [X, 1980],
    report: [X, 2160],
    model_gateway: [150, 140],
    prompts: [150, 300],
    skills: [150, 460],
    tools: [150, 620],
    rag: [X + 400, 160],
    graphrag: [X + 400, 320],
    memory: [X + 400, 480],
  };
  for (const [id, [x, y]] of Object.entries(fixed)) pos[id] = { x, y };
  const specs = arch.nodes.filter((n) => n.group === "specialist").sort((a, b) => a.order - b.order);
  const gap = 270;
  const center = X + NODE_W / 2;
  const start = center - (specs.length * gap - (gap - NODE_W)) / 2;
  specs.forEach((n, i) => {
    pos[n.id] = { x: start + i * gap, y: 1390 };
  });
  let extra = 0;
  for (const n of arch.nodes) {
    if (!pos[n.id]) pos[n.id] = { x: -400, y: 160 * extra++ }; // unknown future node
  }
  return pos;
}

/** Which handles an edge uses (see AgentNode). */
export function edgeHandles(e: ArchEdge): { sourceHandle: string; targetHandle: string } {
  if (e.kind === "support") {
    const left = ["model_gateway", "prompts", "skills", "tools"].includes(e.source);
    return left ? { sourceHandle: "rs", targetHandle: "l" } : { sourceHandle: "ls", targetHandle: "r" };
  }
  if (e.kind === "feedback") {
    if (e.source === "planning") return { sourceHandle: "rs", targetHandle: "r" };
    return { sourceHandle: "ls", targetHandle: "l" };
  }
  if (e.id === "flow:recon->browser") return { sourceHandle: "rs", targetHandle: "t" };
  if (e.id === "flow:browser->mapping") return { sourceHandle: "b", targetHandle: "r" };
  return { sourceHandle: "b", targetHandle: "t" };
}
