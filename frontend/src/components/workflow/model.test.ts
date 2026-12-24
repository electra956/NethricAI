import { describe, expect, it } from "vitest";
import {
  applyEvent,
  applyEvents,
  edgeActivity,
  initialState,
  layout,
  overallStatus,
  type ArchEdge,
  type ArchNode,
  type Architecture,
  type WorkflowEvent,
} from "./model.ts";

const node = (id: string, group: ArchNode["group"] = "pipeline", maturity: ArchNode["maturity"] = "operational"): ArchNode => ({
  id,
  name: id,
  group,
  icon: "bot",
  responsibility: "",
  implementation: [],
  maturity,
  maturity_note: maturity === "operational" ? "" : "note",
  capabilities: [],
  skills: [],
  model: "Not connected",
  order: 0,
});

const edge = (source: string, target: string, kind: ArchEdge["kind"] = "flow", feedback: ArchEdge["feedback"] = null): ArchEdge => ({
  id: `${kind}:${source}->${target}`,
  source,
  target,
  kind,
  label: "",
  feedback,
});

const arch: Architecture = {
  release: "0.10.0rc1",
  nodes: [
    node("orchestrator"),
    node("recon"),
    node("mapping"),
    node("browser", "pipeline", "unavailable"),
    node("prompts", "support"),
    node("dispatch", "dispatch"),
    node("specialist.api", "specialist"),
    node("specialist.session", "specialist"),
    node("verifier"),
  ],
  edges: [
    edge("orchestrator", "recon"),
    edge("recon", "mapping"),
    edge("prompts", "orchestrator", "support"),
    edge("dispatch", "specialist.api", "branch"),
    edge("dispatch", "specialist.session", "branch"),
    edge("specialist.api", "verifier", "merge"),
    edge("specialist.session", "verifier", "merge"),
    edge("verifier", "orchestrator", "feedback", "missing_evidence"),
  ],
  lab_validation: { active_validation_enabled: false, note: "" },
  notes: [],
};

let seq = 0;
const ev = (agent: string, status: WorkflowEvent["status"], extra: Partial<WorkflowEvent> = {}): WorkflowEvent => {
  seq += 1;
  return {
    seq,
    event_id: `wfe_${seq}`,
    at: new Date(Date.UTC(2026, 11, 24, 10, 30, seq)).toISOString(),
    project_id: "p",
    assessment_id: "e",
    correlation_id: "run_1",
    agent_id: agent,
    task_id: null,
    kind: "node.started",
    prev_status: null,
    status,
    label: status,
    summary: `${agent} ${status}`,
    duration_ms: null,
    evidence_refs: [],
    error: null,
    feedback: null,
    source: "orchestrator",
    audit_seq: null,
    ...extra,
  };
};

describe("initial state", () => {
  it("starts idle and marks unavailable components without inventing activity", () => {
    const s = initialState(arch);
    expect(s.nodes.recon.status).toBe("idle");
    expect(s.nodes.browser.status).toBe("unavailable");
    expect(s.lastSeq).toBe(0);
    expect(overallStatus(s).text).toBe("No recorded activity");
    for (const e of arch.edges) expect(edgeActivity(e, s)).toBe("idle");
  });
});

describe("applyEvent", () => {
  it("changes node status only from events and is idempotent by sequence", () => {
    const s0 = initialState(arch);
    const e1 = ev("recon", "executing");
    const s1 = applyEvent(s0, e1);
    expect(s1.nodes.recon.status).toBe("executing");
    expect(applyEvent(s1, e1)).toBe(s1); // duplicate delivery after reconnect
    const s2 = applyEvent(s1, ev("recon", "completed", { duration_ms: 1200, evidence_refs: ["evd_1", "dec_1"] }));
    expect(s2.nodes.recon.status).toBe("completed");
    expect(s2.nodes.recon.lastDurationMs).toBe(1200);
    expect(s2.nodes.recon.evidence).toEqual(["evd_1", "dec_1"]);
    expect(s2.feed).toHaveLength(2);
  });

  it("keeps failures visible after a later success", () => {
    let s = initialState(arch);
    s = applyEvent(s, ev("recon", "denied", { error: "capability_not_enabled" }));
    s = applyEvent(s, ev("recon", "completed"));
    expect(s.nodes.recon.status).toBe("completed");
    expect(s.nodes.recon.errors).toBe(1);
    expect(s.feed.some((e) => e.status === "denied")).toBe(true);
  });

  it("rebuilds identical state from history regardless of delivery order (refresh recovery)", () => {
    const history = [ev("orchestrator", "planning"), ev("recon", "executing"), ev("recon", "completed"), ev("mapping", "executing")];
    const forward = applyEvents(initialState(arch), history);
    const shuffled = applyEvents(initialState(arch), [history[2], history[0], history[3], history[1]]);
    expect(shuffled.nodes).toEqual(forward.nodes);
    expect(shuffled.lastSeq).toBe(forward.lastSeq);
  });

  it("ignores unknown agents for nodes but keeps them in the feed", () => {
    const s = applyEvent(initialState(arch), ev("unknown.node", "completed"));
    expect(s.feed).toHaveLength(1);
    expect(Object.keys(s.nodes)).not.toContain("unknown.node");
  });
});

describe("edgeActivity", () => {
  const [orchToRecon, reconToMapping, support, branchApi, branchSession, mergeApi, , feedbackEdge] = arch.edges;

  it("animates the connection into an executing node from a participating source", () => {
    let s = initialState(arch);
    s = applyEvent(s, ev("orchestrator", "planning"));
    s = applyEvent(s, ev("recon", "executing"));
    expect(edgeActivity(orchToRecon, s)).toBe("active");
    expect(edgeActivity(reconToMapping, s)).toBe("idle"); // inactive path: not animated
  });

  it("marks finished paths as traversed, not active", () => {
    let s = initialState(arch);
    s = applyEvent(s, ev("orchestrator", "executing"));
    s = applyEvent(s, ev("recon", "completed"));
    s = applyEvent(s, ev("orchestrator", "completed"));
    expect(edgeActivity(orchToRecon, s)).toBe("traversed");
  });

  it("represents parallel specialist branches independently", () => {
    let s = initialState(arch);
    s = applyEvent(s, ev("dispatch", "executing", { correlation_id: "wave_1" }));
    s = applyEvent(s, ev("specialist.api", "executing", { correlation_id: "wave_1" }));
    s = applyEvent(s, ev("specialist.session", "executing", { correlation_id: "wave_1" }));
    expect(edgeActivity(branchApi, s)).toBe("active");
    expect(edgeActivity(branchSession, s)).toBe("active");
    s = applyEvent(s, ev("specialist.api", "completed", { evidence_refs: ["cand_1"] }));
    expect(edgeActivity(branchApi, s)).toBe("traversed");
    expect(edgeActivity(branchSession, s)).toBe("active");
  });

  it("highlights evidence merges into the verifier only for agents that produced candidates", () => {
    let s = initialState(arch);
    s = applyEvent(s, ev("specialist.api", "completed", { evidence_refs: ["cand_1"] }));
    s = applyEvent(s, ev("specialist.session", "completed"));
    s = applyEvent(s, ev("verifier", "completed", { evidence_refs: ["cand_1"] }));
    expect(edgeActivity(mergeApi, s)).toBe("active");
    expect(edgeActivity(arch.edges[6], s)).toBe("traversed");
  });

  it("pulses a supporting component only when it acted last", () => {
    let s = applyEvent(initialState(arch), ev("orchestrator", "planning"));
    s = applyEvent(s, ev("prompts", "completed"));
    expect(edgeActivity(support, s)).toBe("active");
    s = applyEvent(s, ev("orchestrator", "executing"));
    expect(edgeActivity(support, s)).toBe("traversed");
  });

  it("shows feedback loops only when the backend reported that feedback", () => {
    let s = applyEvent(initialState(arch), ev("verifier", "completed"));
    expect(edgeActivity(feedbackEdge, s)).toBe("idle");
    s = applyEvent(s, ev("verifier", "completed", { feedback: "missing_evidence" }));
    expect(edgeActivity(feedbackEdge, s)).toBe("active");
    s = applyEvent(s, ev("orchestrator", "executing"));
    expect(edgeActivity(feedbackEdge, s)).toBe("traversed");
  });
});

describe("overallStatus and layout", () => {
  it("reports awaiting approval when a node waits for a human", () => {
    const s = applyEvent(initialState(arch), ev("orchestrator", "awaiting_approval"));
    expect(overallStatus(s).status).toBe("awaiting_approval");
  });

  it("places every node and fans specialists out on one row", () => {
    const pos = layout(arch);
    for (const n of arch.nodes) expect(pos[n.id]).toBeDefined();
    expect(pos["specialist.api"].y).toBe(pos["specialist.session"].y);
  });
});
