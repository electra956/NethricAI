/**
 * Dependency-free diagram export: a standalone SVG of the current node states and edge
 * activity, and a JSON snapshot. Built from the same state the canvas renders.
 */
import {
  NODE_H,
  NODE_W,
  STATUS_META,
  TONE_HEX,
  edgeActivity,
  statusText,
  type Architecture,
  type WorkflowState,
} from "./model.ts";

const esc = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export function diagramSvg(
  arch: Architecture,
  state: WorkflowState,
  positions: Record<string, { x: number; y: number }>,
  title: string,
): string {
  const xs = Object.values(positions).map((p) => p.x);
  const ys = Object.values(positions).map((p) => p.y);
  const minX = Math.min(...xs) - 40;
  const minY = Math.min(...ys) - 80;
  const w = Math.max(...xs) + NODE_W + 40 - minX;
  const h = Math.max(...ys) + NODE_H + 40 - minY;
  const parts: string[] = [];
  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${minX} ${minY} ${w} ${h}" width="${w}" height="${h}" font-family="Inter, Segoe UI, sans-serif">`,
    `<rect x="${minX}" y="${minY}" width="${w}" height="${h}" fill="#080B11"/>`,
    `<text x="${minX + 24}" y="${minY + 40}" fill="#E2E8F0" font-size="22" font-weight="600">${esc(title)}</text>`,
  );
  for (const e of arch.edges) {
    const a = positions[e.source];
    const b = positions[e.target];
    if (!a || !b) continue;
    const act = edgeActivity(e, state);
    const color = act === "active" ? "#38BDF8" : act === "traversed" ? "#00E5A0" : "#334155";
    const dash = e.kind === "feedback" ? ` stroke-dasharray="8 6"` : "";
    parts.push(
      `<line x1="${a.x + NODE_W / 2}" y1="${a.y + NODE_H / 2}" x2="${b.x + NODE_W / 2}" y2="${b.y + NODE_H / 2}" stroke="${color}" stroke-width="${act === "idle" ? 1.2 : 2.4}"${dash} opacity="0.85"/>`,
    );
  }
  for (const n of arch.nodes) {
    const p = positions[n.id];
    const rt = state.nodes[n.id];
    if (!p || !rt) continue;
    const tone = TONE_HEX[STATUS_META[rt.status].tone];
    parts.push(
      `<g><rect x="${p.x}" y="${p.y}" width="${NODE_W}" height="${NODE_H}" rx="14" fill="#111823" stroke="${tone}" stroke-width="2"/>`,
      `<text x="${p.x + 16}" y="${p.y + 30}" fill="#F1F5F9" font-size="14" font-weight="600">${esc(clip(n.name, 30))}</text>`,
      `<text x="${p.x + 16}" y="${p.y + 54}" fill="${tone}" font-size="12">${esc(clip(statusText(rt), 36))}</text>`,
      `<text x="${p.x + 16}" y="${p.y + 76}" fill="#94A3B8" font-size="11">${esc(clip(rt.summary, 40))}</text>`,
      `<text x="${p.x + 16}" y="${p.y + 110}" fill="#64748B" font-size="10">${esc(n.maturity)} · events ${rt.events} · evidence ${rt.evidence.length}</text></g>`,
    );
  }
  parts.push("</svg>");
  return parts.join("\n");
}

export function snapshotJson(arch: Architecture, state: WorkflowState, meta: Record<string, string>): string {
  return JSON.stringify(
    {
      exported_at: new Date().toISOString(),
      ...meta,
      release: arch.release,
      last_seq: state.lastSeq,
      note: "Workflow telemetry snapshot (redacted summaries and identifiers only). Not an audit record.",
      nodes: arch.nodes.map((n) => ({
        id: n.id,
        name: n.name,
        maturity: n.maturity,
        status: state.nodes[n.id]?.status,
        label: state.nodes[n.id]?.label,
        events: state.nodes[n.id]?.events,
        errors: state.nodes[n.id]?.errors,
        evidence_refs: state.nodes[n.id]?.evidence,
      })),
      edges: arch.edges.map((e) => ({ id: e.id, activity: edgeActivity(e, state) })),
    },
    null,
    2,
  );
}

export function download(filename: string, content: string, type: string): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
