import { describe, expect, it } from "vitest";
import { diagramSvg, snapshotJson } from "./exportDiagram.ts";
import { applyEvent, initialState, layout, type Architecture } from "./model.ts";

const arch: Architecture = {
  release: "0.10.0rc1",
  nodes: [
    { id: "orchestrator", name: "Orchestrator <core>", group: "pipeline", icon: "workflow", responsibility: "", implementation: [], maturity: "operational", maturity_note: "", capabilities: [], skills: [], model: "x", order: 0 },
    { id: "recon", name: "Recon Agent", group: "pipeline", icon: "radar", responsibility: "", implementation: [], maturity: "operational", maturity_note: "", capabilities: [], skills: [], model: "x", order: 0 },
  ],
  edges: [{ id: "flow:orchestrator->recon", source: "orchestrator", target: "recon", kind: "flow", label: "", feedback: null }],
  lab_validation: { active_validation_enabled: false, note: "" },
  notes: [],
};

describe("export", () => {
  it("renders a standalone, escaped SVG with status text (not colour alone)", () => {
    const s = applyEvent(initialState(arch), {
      seq: 1, event_id: "wfe_1", at: "2026-12-24T10:30:00Z", project_id: "p", assessment_id: "e",
      correlation_id: "run", agent_id: "recon", task_id: null, kind: "node.started", prev_status: null,
      status: "executing", label: "Executing", summary: "Importing <inventory>", duration_ms: null,
      evidence_refs: [], error: null, feedback: null, source: "orchestrator", audit_seq: null,
    });
    const svg = diagramSvg(arch, s, layout(arch), "Nethric AI & test");
    expect(svg.startsWith("<svg")).toBe(true);
    expect(svg).toContain("Orchestrator &lt;core&gt;");
    expect(svg).toContain("Nethric AI &amp; test");
    expect(svg).toContain("Executing");
    expect(svg).not.toContain("<inventory>");
  });

  it("exports a JSON snapshot that states it is not an audit record", () => {
    const json = JSON.parse(snapshotJson(arch, initialState(arch), { assessment_id: "e" }));
    expect(json.note).toMatch(/Not an audit record/);
    expect(json.nodes).toHaveLength(2);
    expect(json.edges[0].activity).toBe("idle");
  });
});
