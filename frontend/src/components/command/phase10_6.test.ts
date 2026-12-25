import { describe, expect, it } from "vitest";
import { BRIEF_AGENTS, capabilityOf, missingBriefAgents, usesModel } from "../agents/categories.ts";
import type { Overview } from "../nethric/types.ts";
import { dueCount, isDemoFixture, replaySchedule } from "../workflow/demo.ts";
import { DEFAULT_FILTER, categoryOf, filterFeed, levelOf, sinceFor } from "../workflow/feed.ts";
import { applyEvents, initialState, type ArchNode, type Architecture, type WorkflowEvent } from "../workflow/model.ts";
import { invalidUrlLines, stepProblems, suggestUrl } from "../wizardValidation.ts";
import { deriveJourney } from "./journey.ts";

let seq = 0;
const ev = (agent_id: string, kind: string, status: WorkflowEvent["status"], at = "2026-12-24T10:00:00Z", extra: Partial<WorkflowEvent> = {}): WorkflowEvent => ({
  seq: ++seq,
  event_id: `e${seq}`,
  at,
  project_id: "p",
  assessment_id: "a",
  correlation_id: null,
  agent_id,
  task_id: null,
  kind,
  prev_status: null,
  status,
  label: kind,
  summary: "",
  duration_ms: null,
  evidence_refs: [],
  error: null,
  feedback: null,
  source: "audit",
  audit_seq: null,
  ...extra,
});

const node = (id: string, group: ArchNode["group"], extra: Partial<ArchNode> = {}): ArchNode => ({
  id, name: id, group, icon: "bot", responsibility: "", implementation: [], maturity: "operational", maturity_note: "",
  capabilities: [], skills: [], model: "Not connected: rule-based logic (no LLM inference in 0.10.0rc1)", order: 0, ...extra,
});

describe("feed classification", () => {
  it("maps recorded event kinds to the brief's categories", () => {
    expect(categoryOf(ev("scope", "audit:engagement.registered", "completed"))).toBe("assessment_started");
    expect(categoryOf(ev("governance", "audit:policy.decision", "completed"))).toBe("scope_validated");
    expect(categoryOf(ev("recon", "audit:recon.import", "completed"))).toBe("inventory_processed");
    expect(categoryOf(ev("dispatch", "audit:review.wave", "executing"))).toBe("agent_scheduled");
    expect(categoryOf(ev("recon", "node.started", "executing"))).toBe("agent_started");
    expect(categoryOf(ev("recon", "node.finished", "completed"))).toBe("task_completed");
    expect(categoryOf(ev("specialist.api", "audit:finding.candidate", "executing"))).toBe("evidence_recorded");
    expect(categoryOf(ev("verifier", "audit:finding.verified", "completed"))).toBe("verification_completed");
    expect(categoryOf(ev("report", "audit:report.generated", "completed"))).toBe("report_generated");
    expect(categoryOf(ev("rag", "audit:knowledge.retrieval", "completed"))).toBe("knowledge_retrieval");
    expect(categoryOf(ev("specialist.session", "llm.call", "completed"))).toBe("model_call");
    expect(categoryOf(ev("specialist.session", "llm.call", "failed"))).toBe("model_call");
    expect(levelOf(ev("specialist.session", "llm.call", "failed"))).toBe("error");
  });

  it("lets outcome statuses win over kinds", () => {
    expect(categoryOf(ev("recon", "audit:recon.import", "denied"))).toBe("policy_blocked");
    expect(categoryOf(ev("governance", "audit:policy.decision", "awaiting_approval"))).toBe("approval_requested");
    expect(categoryOf(ev("recon", "node.finished", "failed"))).toBe("agent_failed");
  });

  it("derives level from status only (events carry no severity)", () => {
    expect(levelOf(ev("x", "k", "failed"))).toBe("error");
    expect(levelOf(ev("x", "k", "denied"))).toBe("error");
    expect(levelOf(ev("x", "k", "completed", undefined, { error: "boom" }))).toBe("error");
    expect(levelOf(ev("x", "k", "blocked"))).toBe("warning");
    expect(levelOf(ev("x", "k", "awaiting_approval"))).toBe("warning");
    expect(levelOf(ev("x", "k", "completed"))).toBe("info");
  });

  it("filters by agent, level, category and time, hiding retrievals by default", () => {
    const rows = [
      ev("rag", "audit:knowledge.retrieval", "completed", "2026-12-24T10:00:00Z"),
      ev("recon", "audit:recon.import", "denied", "2026-12-24T10:05:00Z"),
      ev("recon", "node.finished", "completed", "2026-12-24T10:20:00Z"),
      ev("report", "audit:report.generated", "completed", "2026-12-24T10:30:00Z"),
    ];
    expect(filterFeed(rows, DEFAULT_FILTER).map((e) => e.agent_id)).toEqual(["recon", "recon", "report"]);
    expect(filterFeed(rows, { ...DEFAULT_FILTER, hideRetrievals: false })).toHaveLength(4);
    expect(filterFeed(rows, { ...DEFAULT_FILTER, category: "knowledge_retrieval" })).toHaveLength(1);
    expect(filterFeed(rows, { ...DEFAULT_FILTER, agent: "recon" })).toHaveLength(2);
    expect(filterFeed(rows, { ...DEFAULT_FILTER, level: "error" }).map((e) => e.kind)).toEqual(["audit:recon.import"]);
    const since = sinceFor(rows, 15 * 60_000); // 15 min before the newest event (10:30)
    expect(filterFeed(rows, { ...DEFAULT_FILTER, since }).map((e) => e.agent_id)).toEqual(["recon", "report"]);
    expect(sinceFor([], 1000)).toBe("");
  });
});

describe("demo replay", () => {
  const rows = [
    ev("a", "k", "completed", "2026-12-24T10:00:00.000Z"),
    ev("a", "k", "completed", "2026-12-24T10:00:00.300Z"),
    ev("a", "k", "completed", "2026-12-24T11:00:00.000Z"), // one-hour idle gap is shortened
  ];
  it("keeps short gaps, caps long ones and scales by speed", () => {
    expect(replaySchedule(rows)).toEqual([0, 300, 1200]);
    expect(replaySchedule(rows, 2)).toEqual([0, 150, 600]);
  });
  it("counts due events by elapsed time", () => {
    const s = [0, 300, 1200];
    expect(dueCount(s, -1)).toBe(0);
    expect(dueCount(s, 0)).toBe(1);
    expect(dueCount(s, 1199)).toBe(2);
    expect(dueCount(s, 5000)).toBe(3);
  });
  it("accepts only a recorded isolated-lab fixture", () => {
    expect(isDemoFixture(null)).toBe(false);
    expect(isDemoFixture({ meta: { kind: "scripted" }, architecture: {}, events: [], overview: {} })).toBe(false);
    expect(isDemoFixture({ meta: { kind: "recorded_isolated_lab_run" }, architecture: {}, events: [], overview: {} })).toBe(true);
  });
});

describe("assessment journey", () => {
  const arch: Architecture = {
    release: "t",
    nodes: [node("recon", "pipeline"), node("mapping", "pipeline"), node("verifier", "pipeline"), node("report", "pipeline"), node("specialist.api", "specialist")],
    edges: [],
    lab_validation: { active_validation_enabled: false, note: "" },
    notes: [],
  };
  const ov = (o: Partial<Overview> = {}): Overview => ({
    engagement: { id: "e", name: "Demo", environment: "isolated_lab", status: "approved", digest: "abcdef0123456789" },
    simulated: true,
    observations: { total: 0, by_scope: {} },
    evidence: 0,
    features: 0,
    coverage: {} as Overview["coverage"],
    candidates: {},
    findings: {},
    runs: [],
    sessions: [],
    reports: 0,
    ...o,
  });

  it("shows nothing as done without data", () => {
    const steps = deriveJourney(null, null);
    expect(steps.every((s) => s.state === "not_started")).toBe(true);
  });

  it("marks steps done only from recorded counts", () => {
    const steps = Object.fromEntries(deriveJourney(ov({ observations: { total: 5, by_scope: {} }, features: 2 }), initialState(arch)).map((s) => [s.id, s.state]));
    expect(steps).toMatchObject({ target: "done", scope: "done", recon: "done", map: "done", review: "not_started", report: "not_started" });
  });

  it("shows running and waiting from live node state", () => {
    const s = applyEvents(initialState(arch), [ev("mapping", "node.started", "executing"), ev("report", "x", "awaiting_approval")]);
    const steps = Object.fromEntries(deriveJourney(ov(), s).map((x) => [x.id, x.state]));
    expect(steps.map).toBe("active");
    expect(steps.report).toBe("waiting");
  });

  it("flags a non-approved engagement as blocked", () => {
    const steps = deriveJourney(ov({ engagement: { id: "e", name: "D", environment: "production", status: "suspended", digest: "x" } }), null);
    expect(steps.find((s) => s.id === "scope")?.state).toBe("blocked");
  });
});

describe("brief agent mapping", () => {
  const ids = [
    "recon", "browser", "specialist.client_input", "specialist.server_input", "specialist.api",
    "specialist.authentication", "specialist.session", "specialist.authorization",
    "specialist.configuration", "specialist.business_logic", "specialist.ai_application",
  ];
  it("maps every brief agent to registered nodes and invents none", () => {
    expect(missingBriefAgents(ids.map((id) => node(id, id.startsWith("specialist.") ? "specialist" : "pipeline")))).toEqual([]);
    expect(BRIEF_AGENTS.filter((b) => b.categoryOnly).map((b) => b.name)).toEqual(["XSS Review Agent", "SQL Injection Review Agent"]);
    expect(missingBriefAgents([node("recon", "pipeline")]).length).toBeGreaterThan(0);
  });
  it("reports capability and model use from catalog fields", () => {
    expect(capabilityOf(node("specialist.server_input", "specialist", { produces_candidates: false }))).toBe("gaps_only");
    expect(capabilityOf(node("specialist.api", "specialist", { produces_candidates: true }))).toBe("findings");
    expect(usesModel(node("recon", "pipeline"))).toBe(false);
    expect(usesModel(node("model_gateway", "support", { model: "openai:gpt-x (default)" }))).toBe(true);
  });
});

describe("wizard validation", () => {
  it("rejects bare hosts and suggests https", () => {
    expect(invalidUrlLines("https://ok.example\nCrypto.com\n\nftp://x.example")).toEqual(["Crypto.com", "ftp://x.example"]);
    expect(suggestUrl("Crypto.com")).toBe("https://Crypto.com");
    expect(suggestUrl("ftp://x.example")).toBeNull();
  });
  it("reports problems on the step where they happen", () => {
    const p = stepProblems({ targetUrl: "app.example.com", authRef: "ab", approvedAssets: "Crypto.com", exclusions: "" });
    expect(p[1]).toHaveLength(1);
    expect(p[2].join(" ")).toContain("did you mean https://Crypto.com");
    expect(p[2].join(" ")).toContain("3 to 500");
    const ok = stepProblems({ targetUrl: "https://app.example.com", authRef: "SOW-1", approvedAssets: "https://api.example.com/v1", exclusions: "" });
    expect(ok[1]).toEqual([]);
    expect(ok[2]).toEqual([]);
  });
});
