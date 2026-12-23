import React, { useMemo, useState } from "react";
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { AppGraph, GraphNodeData } from "../../types.ts";
import { BasisBadge, label } from "./ui.tsx";

const COLUMNS = [
  "trust_boundary",
  "asset",
  "feature",
  "workflow",
  "page",
  "form",
  "schema_field",
  "endpoint",
  "http_method",
  "auth_requirement",
  "role",
  "evidence",
];

const KIND_COLOR: Record<string, string> = {
  feature: "#0e7490",
  workflow: "#155e75",
  page: "#1e3a8a",
  asset: "#334155",
  endpoint: "#3730a3",
  http_method: "#4338ca",
  form: "#6d28d9",
  schema_field: "#5b21b6",
  role: "#065f46",
  auth_requirement: "#92400e",
  evidence: "#3f3f46",
  trust_boundary: "#7f1d1d",
};

const BASIS_BORDER: Record<string, string> = {
  observed: "2px solid #10b981",
  inferred: "2px dashed #f59e0b",
  analyst: "2px solid #8b5cf6",
};

const EDGE_COLOR: Record<string, string> = {
  observed: "#64748b",
  inferred: "#f59e0b",
  analyst: "#8b5cf6",
};

interface Props {
  graph: AppGraph;
  selectedFeatureId: string | null;
  onSelectFeature: (id: string) => void;
}

export const ApplicationGraphView: React.FC<Props> = ({
  graph,
  selectedFeatureId,
  onSelectFeature,
}) => {
  const [showEvidence, setShowEvidence] = useState(false);
  const [focusOnly, setFocusOnly] = useState(true);
  const [inspected, setInspected] = useState<GraphNodeData | null>(null);

  // Nodes relevant to the selected feature: its members/workflows and their neighbours.
  const focus = useMemo(() => {
    if (!selectedFeatureId) return null;
    const members = new Set<string>([selectedFeatureId]);
    for (const e of graph.edges) {
      if ((e.kind === "belongs_to" || e.kind === "part_of") && e.target === selectedFeatureId) {
        members.add(e.source);
      }
    }
    const out = new Set(members);
    for (const e of graph.edges) {
      if (members.has(e.source)) out.add(e.target);
      if (members.has(e.target) && e.kind !== "belongs_to") out.add(e.source);
    }
    // one more hop from endpoints to their methods' roles
    for (const e of graph.edges) {
      if (out.has(e.source) && (e.kind === "accessed_by" || e.kind === "has_method")) {
        out.add(e.target);
      }
    }
    return out;
  }, [graph, selectedFeatureId]);

  const { nodes, edges } = useMemo(() => {
    const visible = graph.nodes.filter(
      (n) =>
        (showEvidence || n.kind !== "evidence") &&
        (!focusOnly || !focus || focus.has(n.id)),
    );
    const ids = new Set(visible.map((n) => n.id));
    // Layered layout: one horizontal band per node kind (top to bottom in COLUMNS order),
    // nodes centred in their band and wrapped at PER_LINE so the graph stays readable.
    const PER_LINE = 6;
    const counts: Record<string, number> = {};
    for (const n of visible) counts[n.kind] = (counts[n.kind] ?? 0) + 1;
    const bandTop: Record<string, number> = {};
    let y = 0;
    for (const k of COLUMNS) {
      if (!counts[k]) continue;
      bandTop[k] = y;
      y += Math.ceil(counts[k] / PER_LINE) * 70 + 40;
    }
    const seen: Record<string, number> = {};
    const rfNodes: Node[] = visible.map((n) => {
      const i = (seen[n.kind] = (seen[n.kind] ?? -1) + 1);
      const inLine = Math.min(PER_LINE, counts[n.kind] - Math.floor(i / PER_LINE) * PER_LINE);
      const x = ((i % PER_LINE) - (inLine - 1) / 2) * 200;
      const top = (bandTop[n.kind] ?? 0) + Math.floor(i / PER_LINE) * 70;
      const dim = focus && !focus.has(n.id);
      return {
        id: n.id,
        position: { x, y: top },
        data: { label: n.label },
        style: {
          background: KIND_COLOR[n.kind] ?? "#334155",
          color: "#f1f5f9",
          border: n.id === selectedFeatureId ? "3px solid #22d3ee" : BASIS_BORDER[n.basis],
          borderRadius: 8,
          fontSize: 10,
          width: 180,
          padding: 6,
          opacity: dim ? 0.25 : 1,
        },
      };
    });
    const rfEdges: Edge[] = graph.edges
      .filter((e) => ids.has(e.source) && ids.has(e.target))
      .map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.kind === "belongs_to" || e.kind === "requires" ? label(e.kind) : undefined,
        style: {
          stroke: EDGE_COLOR[e.basis],
          strokeDasharray: e.basis === "inferred" ? "5 4" : undefined,
          opacity: focus && !(focus.has(e.source) && focus.has(e.target)) ? 0.15 : 0.8,
        },
        labelStyle: { fontSize: 8, fill: "#94a3b8" },
        markerEnd: { type: MarkerType.ArrowClosed, color: EDGE_COLOR[e.basis] },
      }));
    return { nodes: rfNodes, edges: rfEdges };
  }, [graph, focus, focusOnly, showEvidence, selectedFeatureId]);

  const byId = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph]);

  return (
    <div className="card overflow-hidden">
      <div className="flex flex-wrap items-center gap-3 border-b border-slate-800 px-3 py-2 text-[11px] text-slate-400">
        <span className="font-semibold text-slate-200">Application graph</span>
        <span>{graph.nodes.length} nodes · {graph.edges.length} edges</span>
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={focusOnly} onChange={(e) => setFocusOnly(e.target.checked)} />
          focus selected feature
        </label>
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={showEvidence} onChange={(e) => setShowEvidence(e.target.checked)} />
          evidence nodes
        </label>
        <span className="ml-auto flex items-center gap-2">
          <BasisBadge basis="observed" /> <BasisBadge basis="inferred" /> <BasisBadge basis="analyst" />
        </span>
      </div>
      <div style={{ height: 560 }} className="relative bg-slate-950">
        <ReactFlow
          key={`${selectedFeatureId ?? "all"}-${focusOnly}-${showEvidence}`}
          colorMode="dark"
          nodes={nodes}
          edges={edges}
          fitView
          minZoom={0.1}
          nodesConnectable={false}
          onNodeClick={(_, n) => {
            const data = byId.get(n.id) ?? null;
            setInspected(data);
            if (data?.kind === "feature") onSelectFeature(data.id);
          }}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1e293b" gap={24} />
          <MiniMap pannable zoomable maskColor="rgba(2,6,23,0.7)" nodeColor={(n) => String(n.style?.background ?? "#334155")} />
          <Controls showInteractive={false} />
        </ReactFlow>
        {inspected && (
          <div className="absolute bottom-3 left-3 max-w-sm rounded-lg border border-slate-700 bg-slate-900/95 p-3 text-[11px] text-slate-300 shadow-xl">
            <div className="mb-1 flex items-center gap-2">
              <span className="font-semibold text-white">{inspected.label}</span>
              <BasisBadge basis={inspected.basis} />
              <button type="button" className="ml-auto text-slate-500 hover:text-slate-200" onClick={() => setInspected(null)}>
                ✕
              </button>
            </div>
            <div className="text-slate-400">
              {label(inspected.kind)} · confidence {inspected.confidence}
            </div>
            {inspected.rationale && (
              <div className="mt-1 text-amber-300/90">
                {inspected.inferred_by ? `${inspected.inferred_by}: ` : ""}
                {inspected.rationale}
              </div>
            )}
            <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all text-[10px] text-slate-400">
              {JSON.stringify(inspected.attributes, null, 1)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
};
