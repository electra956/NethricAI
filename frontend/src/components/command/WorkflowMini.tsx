import React, { memo, useCallback, useMemo, useState } from "react";
import {
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge,
  type Node,
  type NodeChange,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AgentIcon, StatusIcon } from "../workflow/AgentNode.tsx";
import { STATUS_META, TONE_HEX, edgeActivity, type ArchEdge, type ArchNode, type NodeRuntime, type WorkflowState } from "../workflow/model.ts";

/**
 * Compact, read-only pipeline diagram for the Command Center. Same node states and edge
 * rules as the Live Workflow view (edges animate only on recorded transitions); supporting
 * components and feedback loops are left to the full view.
 */
const W = 136;
const COL = 150;
const PER_ROW = 5;
// Snake layout that fits a ~750 px card: intake left→right, planning back right→left,
// specialists in a grid, then verification left→right.
const ROW_A: Array<[string, number]> = [["scope", 0], ["governance", 1], ["orchestrator", 2], ["recon", 3], ["browser", 4]];
const ROW_B: Array<[string, number]> = [["mapping", 4], ["planning", 3], ["dispatch", 2]];
const ROW_C: string[] = ["verifier", "audit_engine", "risk", "report"];
const B_Y = 105;
const SPEC_Y = 215;
const SPEC_ROW_H = 50;

function miniLayout(nodes: ArchNode[]): Record<string, { x: number; y: number }> {
  const pos: Record<string, { x: number; y: number }> = {};
  for (const [id, c] of ROW_A) pos[id] = { x: c * COL, y: 0 };
  for (const [id, c] of ROW_B) pos[id] = { x: c * COL, y: B_Y };
  const specs = nodes.filter((n) => n.group === "specialist").sort((a, b) => a.order - b.order);
  specs.forEach((n, i) => (pos[n.id] = { x: (i % PER_ROW) * COL, y: SPEC_Y + Math.floor(i / PER_ROW) * SPEC_ROW_H }));
  const cY = SPEC_Y + Math.max(1, Math.ceil(specs.length / PER_ROW)) * SPEC_ROW_H + 45;
  ROW_C.forEach((id, i) => (pos[id] = { x: (i + 0.5) * COL, y: cY }));
  return pos;
}

function handles(e: ArchEdge, pos: Record<string, { x: number; y: number }>): { sourceHandle: string; targetHandle: string } {
  const a = pos[e.source];
  const b = pos[e.target];
  if (!a || !b) return { sourceHandle: "r", targetHandle: "l" };
  if (Math.abs(a.y - b.y) > 20) return { sourceHandle: "b", targetHandle: "t" };
  return b.x >= a.x ? { sourceHandle: "r", targetHandle: "l" } : { sourceHandle: "ls", targetHandle: "rt" };
}

interface MiniData extends Record<string, unknown> {
  arch: ArchNode;
  rt: NodeRuntime;
  selected: boolean;
}

const MiniNodeImpl: React.FC<NodeProps> = ({ data }) => {
  const { arch, rt, selected } = data as MiniData;
  const meta = STATUS_META[rt.status];
  const color = TONE_HEX[meta.tone];
  const gaps = arch.group === "specialist" && arch.produces_candidates === false;
  const h = "!h-1.5 !w-1.5 !min-w-0 !border-0 !bg-slate-600";
  return (
    <div
      className="flex items-center gap-1.5 rounded-md border bg-slate-900 px-2 py-1.5 text-left"
      style={{ width: W, borderColor: selected ? "#00E5A0" : `${color}88`, boxShadow: rt.status === "executing" || rt.status === "planning" ? `0 0 0 2px ${color}44` : undefined }}
      data-testid={`mini-node-${arch.id}`}
      data-status={rt.status}
      title={`${arch.name}: ${meta.label}${gaps ? " · evidence gaps only" : ""}`}
    >
      <Handle type="target" position={Position.Left} id="l" className={h} />
      <Handle type="target" position={Position.Top} id="t" className={h} />
      <Handle type="source" position={Position.Right} id="r" className={h} />
      <Handle type="source" position={Position.Bottom} id="b" className={h} />
      <Handle type="source" position={Position.Left} id="ls" className={h} />
      <Handle type="target" position={Position.Right} id="rt" className={h} />
      <AgentIcon icon={arch.icon} className="h-3.5 w-3.5 shrink-0 text-slate-300" />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[10.5px] font-medium leading-tight text-slate-100">{arch.name.replace(/ Agent$/, "")}</span>
        <span className="flex items-center gap-1 text-[9.5px] leading-tight" style={{ color }}>
          <StatusIcon status={rt.status} className="h-2.5 w-2.5" />
          {meta.label}
          {gaps && <span className="text-amber-300/80">· gaps</span>}
        </span>
      </span>
    </div>
  );
};
const MiniNode = memo(MiniNodeImpl);

const GroupBox: React.FC<NodeProps> = ({ data }) => (
  <div className="h-full w-full rounded-lg border border-dashed border-slate-700/80 bg-slate-950/30">
    <span className="absolute -top-2.5 left-3 bg-slate-900 px-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
      {(data as { label: string }).label}
    </span>
  </div>
);

const nodeTypes = { mini: MiniNode, box: GroupBox };

export const WorkflowMini: React.FC<{
  arch: { nodes: ArchNode[]; edges: ArchEdge[] };
  state: WorkflowState;
  selected: string | null;
  onSelect: (id: string) => void;
}> = (props) => (
  <ReactFlowProvider>
    <Inner {...props} />
  </ReactFlowProvider>
);

const Inner: React.FC<{ arch: { nodes: ArchNode[]; edges: ArchEdge[] }; state: WorkflowState; selected: string | null; onSelect: (id: string) => void }> = ({
  arch,
  state,
  selected,
  onSelect,
}) => {
  const shownNodes = useMemo(() => arch.nodes.filter((n) => n.group !== "support"), [arch]);
  const pos = useMemo(() => miniLayout(shownNodes), [shownNodes]);
  const [measured, setMeasured] = useState<Record<string, { width: number; height: number }>>({});
  const onNodesChange = useCallback((changes: NodeChange[]) => {
    const dims: Record<string, { width: number; height: number }> = {};
    for (const c of changes) if (c.type === "dimensions" && c.dimensions) dims[c.id] = c.dimensions;
    if (Object.keys(dims).length) setMeasured((m) => ({ ...m, ...dims }));
  }, []);

  const specCount = shownNodes.filter((n) => n.group === "specialist").length;
  const nodes: Node[] = useMemo(() => {
    const out: Node[] = [];
    if (specCount > 0) {
      const rows = Math.ceil(specCount / PER_ROW);
      out.push({
        id: "__spec_box",
        type: "box",
        position: { x: -12, y: SPEC_Y - 20 },
        data: { label: "Specialist review agents" },
        style: { width: (PER_ROW - 1) * COL + W + 24, height: rows * SPEC_ROW_H + 26 },
        selectable: false,
        draggable: false,
        zIndex: -1,
        measured: measured.__spec_box,
      });
    }
    for (const n of shownNodes) {
      const rt = state.nodes[n.id];
      if (!rt || !pos[n.id]) continue;
      out.push({ id: n.id, type: "mini", position: pos[n.id], data: { arch: n, rt, selected: selected === n.id } satisfies MiniData, measured: measured[n.id] });
    }
    return out;
  }, [shownNodes, state, pos, selected, measured, specCount]);

  const edges: Edge[] = useMemo(() => {
    const ids = new Set(nodes.map((n) => n.id));
    const out: Edge[] = [];
    for (const e of arch.edges) {
      if (e.kind === "support" || e.kind === "feedback" || !ids.has(e.source) || !ids.has(e.target)) continue;
      const act = edgeActivity(e, state);
      // 22 branch/merge edges would hide the grid: show them only while data is moving.
      if ((e.kind === "branch" || e.kind === "merge") && act !== "active") continue;
      const color = act === "active" ? TONE_HEX.violet : act === "traversed" ? `${TONE_HEX.green}99` : "#334155";
      out.push({
        id: e.id,
        source: e.source,
        target: e.target,
        ...handles(e, pos),
        animated: act === "active",
        style: { stroke: color, strokeWidth: act === "active" ? 2 : 1.2 },
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 12, height: 12 },
        data: { activity: act },
      });
    }
    return out;
  }, [arch.edges, nodes, state, pos]);

  return (
    <div className="h-[28rem] w-full rounded-lg border border-slate-800 bg-slate-950/60" data-testid="workflow-mini">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodesChange={onNodesChange}
        onNodeClick={(_, n) => n.type === "mini" && onSelect(n.id)}
        fitView
        fitViewOptions={{ padding: 0.05 }}
        minZoom={0.3}
        maxZoom={1.4}
        nodesDraggable={false}
        nodesConnectable={false}
        panOnScroll={false}
        zoomOnScroll={false}
        preventScrolling={false}
        proOptions={{ hideAttribution: true }}
        colorMode="dark"
        style={{ background: "transparent" }}
      />
    </div>
  );
};
