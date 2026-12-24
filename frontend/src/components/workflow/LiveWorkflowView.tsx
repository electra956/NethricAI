import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type Node,
  type NodeChange,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Ban,
  Boxes,
  Check,
  Download,
  Expand,
  FastForward,
  History,
  Maximize2,
  Minimize2,

  Pause,
  Play,
  Radio,
  Square,
  StepBack,
  StepForward,
  X,
} from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project } from "../../types.ts";
import { errMsg } from "../nethric/kit.tsx";
import { AgentIcon, AgentNode, StatusIcon, type AgentNodeData } from "./AgentNode.tsx";
import { diagramSvg, download, snapshotJson } from "./exportDiagram.ts";
import {
  ACTIVE,
  MATURITY_META,
  NODE_H,
  STATUS_META,
  TONE_HEX,
  applyEvent,
  applyEvents,
  edgeActivity,
  edgeHandles,
  formatClock,
  formatDuration,
  initialState,
  layout,
  overallStatus,
  statusText,
  type ArchNode,
  type Architecture,
  type WorkflowEvent,
  type WorkflowState,
} from "./model.ts";
import { connectWorkflowStream, type StreamStatus } from "./stream.ts";

type Mode = "architecture" | "live" | "replay";
type Tab = "activity" | "errors" | "approvals" | "audit";

interface RunRow {
  run_id: string;
  status: string;
  created_at: string;
}

interface RunView {
  run_id: string;
  status: string;
  status_reason: string | null;
  iteration: number;
  awaiting_approval: string[];
  tasks: Array<{
    id: string;
    kind: string;
    state: string;
    reason: string | null;
    iteration: number;
    inputs?: Record<string, unknown>;
    result?: Record<string, unknown>;
  }>;
  plan_history: Array<{ iteration: number; why: string; added: string[]; rejected?: unknown[] }>;
  adaptations: Array<{ iteration: number; kind: string; change: string; reason: string }>;
  gaps: Array<{ kind: string; subject: string; detail: string }>;
  follow_ups: Array<{ request_id: string; target: string; status: string; reasons: string[] }>;
  recommendations: Array<{ feature: string; test_case_id: string; title: string; references: string[] }>;
  knowledge: Record<string, Array<{ chunk_id: string; document: string; locator: string }>>;
}

const FINAL = new Set(["completed", "partial", "blocked", "inconclusive", "cancelled"]);
const AGENT_TASKS: Record<string, string[]> = {
  recon: ["inventory", "normalize"],
  mapping: ["map_features"],
  rag: ["retrieve_knowledge"],
  planning: ["recommend_tests"],
  governance: ["policy_review"],
};
const SAFE_INPUT_KEYS = new Set(["source_id", "feature_id", "iteration", "objective_area"]);
const nodeTypes = { agent: AgentNode };

async function fetchAllEvents(base: string, correlation?: string): Promise<WorkflowEvent[]> {
  const out: WorkflowEvent[] = [];
  let after = 0;
  for (let page = 0; page < 50; page++) {
    const q = new URLSearchParams({ after: String(after), limit: "2000" });
    if (correlation) q.set("correlation_id", correlation);
    const rows = await apiFetch<WorkflowEvent[]>(`${base}/events?${q.toString()}`);
    out.push(...rows);
    if (rows.length < 2000) break;
    after = rows[rows.length - 1].seq;
  }
  return out;
}

const Chip: React.FC<{ tone: keyof typeof TONE_HEX; children: React.ReactNode; title?: string }> = ({ tone, children, title }) => (
  <span
    title={title}
    className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] font-medium"
    style={{ color: TONE_HEX[tone], borderColor: `${TONE_HEX[tone]}66`, background: `${TONE_HEX[tone]}14` }}
  >
    {children}
  </span>
);

export const LiveWorkflowView: React.FC<{ project: Project | null; engagement: Engagement | null }> = (props) => (
  <ReactFlowProvider>
    <Workspace {...props} />
  </ReactFlowProvider>
);

const Workspace: React.FC<{ project: Project | null; engagement: Engagement | null }> = ({ project, engagement }) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}/workflow` : null;
  const runBase = project ? `/api/v1/projects/${project.id}/orchestrator/runs` : null;
  const flow = useReactFlow();
  const shell = useRef<HTMLDivElement>(null);
  const feedRef = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  const userPickedRun = useRef(false);

  const [arch, setArch] = useState<Architecture | null>(null);
  const [live, setLive] = useState<WorkflowState | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [stream, setStream] = useState<{ status: StreamStatus; detail?: string }>({ status: "offline" });
  const [mode, setMode] = useState<Mode>("live");
  const [selected, setSelected] = useState<string | null>("orchestrator");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [groups, setGroups] = useState({ pipeline: true, support: true, specialist: true });
  const [onlyActive, setOnlyActive] = useState(false);
  const [feedFilter, setFeedFilter] = useState<string>("");
  const [tab, setTab] = useState<Tab>("activity");
  const [runs, setRuns] = useState<RunRow[]>([]);
  const [runId, setRunId] = useState<string | null>(null);
  const [run, setRun] = useState<RunView | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [full, setFull] = useState(false);
  // replay
  const [replayEvents, setReplayEvents] = useState<WorkflowEvent[]>([]);
  const [replayCorr, setReplayCorr] = useState<string>("");
  const [replayIdx, setReplayIdx] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [rejectFor, setRejectFor] = useState<string | null>(null);
  const [rejectReason, setRejectReason] = useState("");

  const positions = useMemo(() => (arch ? layout(arch) : {}), [arch]);
  // React Flow hides nodes until measured; nodes are rebuilt from workflow state on every
  // event, so measured sizes are kept here and passed back in.
  const [measured, setMeasured] = useState<Record<string, { width: number; height: number }>>({});
  const onNodesChange = useCallback((changes: NodeChange[]) => {
    const dims: Record<string, { width: number; height: number }> = {};
    for (const c of changes) if (c.type === "dimensions" && c.dimensions) dims[c.id] = c.dimensions;
    if (Object.keys(dims).length) setMeasured((m) => ({ ...m, ...dims }));
  }, []);

  /* ------------------------------------------------------------- loading */
  const loadRuns = useCallback(async () => {
    if (!base) return;
    const st = await apiFetch<{ runs: RunRow[] }>(`${base}/state`);
    setRuns(st.runs);
    const newest = st.runs[st.runs.length - 1]?.run_id ?? null;
    setRunId((prev) => (userPickedRun.current && prev && st.runs.some((r) => r.run_id === prev) ? prev : newest));
  }, [base]);

  useEffect(() => {
    if (!base) return;
    let stop: (() => void) | null = null;
    let cancelled = false;
    setArch(null);
    setLive(null);
    setLoadError(null);
    (async () => {
      try {
        const a = await apiFetch<Architecture>(`${base}/architecture`);
        const history = await fetchAllEvents(base);
        if (cancelled) return;
        const s = applyEvents(initialState(a), history);
        setArch(a);
        setLive(s);
        await loadRuns();
        if (cancelled) return;
        stop = connectWorkflowStream({
          url: `${base}/stream`,
          after: s.lastSeq,
          onEvent: (ev) => setLive((cur) => (cur ? applyEvent(cur, ev) : cur)),
          onStatus: (status, detail) => setStream({ status, detail }),
        });
      } catch (e) {
        if (!cancelled) setLoadError(errMsg(e));
      }
    })();
    return () => {
      cancelled = true;
      stop?.();
    };
  }, [base, loadRuns]);

  // Event-driven refresh of the run list / run detail (no polling timers).
  // Keyed on counts, not on the latest event: the stream delivers events in batches.
  const orchKey = `${live?.nodes["orchestrator"]?.events ?? 0}:${live?.nodes["governance"]?.events ?? 0}`;
  useEffect(() => {
    if (!base || orchKey === "0:0") return;
    loadRuns().catch(() => {});
  }, [orchKey, base, loadRuns]);

  const loadRun = useCallback(async () => {
    if (!runBase || !runId) {
      setRun(null);
      return;
    }
    try {
      setRun(await apiFetch<RunView>(`${runBase}/${runId}`));
    } catch {
      setRun(null);
    }
  }, [runBase, runId]);
  useEffect(() => {
    loadRun();
  }, [loadRun, orchKey]);

  /* -------------------------------------------------------------- replay */
  const enterReplay = useCallback(
    async (corr: string) => {
      if (!base) return;
      setPlaying(false);
      try {
        const evs = await fetchAllEvents(base, corr || undefined);
        setReplayEvents(evs);
        setReplayIdx(0);
      } catch (e) {
        setActionMsg(errMsg(e));
      }
    },
    [base],
  );
  useEffect(() => {
    if (mode === "replay") enterReplay(replayCorr);
  }, [mode, replayCorr, enterReplay]);
  useEffect(() => {
    if (!playing || mode !== "replay") return;
    if (replayIdx >= replayEvents.length) {
      setPlaying(false);
      return;
    }
    // Steps through *recorded* events in order; the interval only paces playback.
    const t = window.setTimeout(() => setReplayIdx((i) => i + 1), 700 / speed);
    return () => window.clearTimeout(t);
  }, [playing, replayIdx, replayEvents.length, speed, mode]);

  const replayState = useMemo(
    () => (arch && mode === "replay" ? applyEvents(initialState(arch), replayEvents.slice(0, replayIdx)) : null),
    [arch, mode, replayEvents, replayIdx],
  );
  const view: WorkflowState | null = mode === "replay" ? replayState : live;

  /* ------------------------------------------------------- flow elements */
  const toggle = useCallback((id: string) => {
    setExpanded((cur) => {
      const n = new Set(cur);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  }, []);

  const visible = useCallback(
    (n: ArchNode) => {
      const g = n.group === "dispatch" ? "pipeline" : n.group;
      if (!groups[g as keyof typeof groups]) return false;
      if (onlyActive && view && mode !== "architecture") {
        const st = view.nodes[n.id]?.status;
        return st !== undefined && st !== "idle" && st !== "unavailable";
      }
      return true;
    },
    [groups, onlyActive, view, mode],
  );

  const nodes: Node[] = useMemo(() => {
    if (!arch || !view) return [];
    return arch.nodes.filter(visible).map((n) => ({
      id: n.id,
      type: "agent",
      position: positions[n.id],
      measured: measured[n.id],
      data: {
        arch: n,
        rt: view.nodes[n.id],
        mode,
        selected: selected === n.id,
        expanded: expanded.has(n.id),
        onToggle: toggle,
      } satisfies AgentNodeData,
    }));
  }, [arch, view, positions, mode, selected, expanded, toggle, visible, measured]);

  const edges: Edge[] = useMemo(() => {
    if (!arch || !view) return [];
    const shown = new Set(nodes.map((n) => n.id));
    return arch.edges
      .filter((e) => shown.has(e.source) && shown.has(e.target))
      .map((e) => {
        const act = mode === "architecture" ? "idle" : edgeActivity(e, view);
        const color =
          e.kind === "feedback"
            ? act === "idle" ? "#475569" : TONE_HEX.amber
            : act === "active" ? TONE_HEX.blue : act === "traversed" ? `${TONE_HEX.green}99` : "#334155";
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          ...edgeHandles(e),
          type: e.kind === "feedback" ? "smoothstep" : "default",
          animated: act === "active",
          label: e.label || undefined,
          labelStyle: { fill: "#94A3B8", fontSize: 10 },
          labelBgStyle: { fill: "#0B0F19" },
          style: {
            stroke: color,
            strokeWidth: act === "active" ? 2.4 : act === "traversed" ? 1.8 : 1.1,
            strokeDasharray: e.kind === "feedback" ? "6 5" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
          data: { activity: act },
        } satisfies Edge;
      });
  }, [arch, view, nodes, mode]);

  /* ------------------------------------------------------------- actions */
  const runRow = runs.find((r) => r.run_id === runId) ?? null;
  const runStatus = run?.status ?? runRow?.status ?? null;
  const act = async (path: string, body?: unknown) => {
    if (!runBase || !runId) return;
    setBusy(true);
    setActionMsg(null);
    try {
      await apiFetch(`${runBase}/${runId}${path}`, { method: "POST", body: body ? JSON.stringify(body) : undefined });
      await Promise.all([loadRuns(), loadRun()]);
    } catch (e) {
      setActionMsg(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleFull = async () => {
    if (!document.fullscreenElement) {
      await shell.current?.requestFullscreen?.().catch(() => {});
    } else {
      await document.exitFullscreen().catch(() => {});
    }
  };
  useEffect(() => {
    const h = () => setFull(Boolean(document.fullscreenElement));
    document.addEventListener("fullscreenchange", h);
    return () => document.removeEventListener("fullscreenchange", h);
  }, []);

  const exportSvg = () => {
    if (!arch || !view || !engagement) return;
    const title = `Nethric AI · ${engagement.name} · ${mode === "replay" ? "replay" : mode} · seq ${view.lastSeq}`;
    download(`nethric-workflow-${engagement.id}.svg`, diagramSvg(arch, view, positions, title), "image/svg+xml");
  };
  const exportJson = () => {
    if (!arch || !view || !engagement) return;
    download(
      `nethric-workflow-${engagement.id}.json`,
      snapshotJson(arch, view, { assessment_id: engagement.id, assessment: engagement.name, mode }),
      "application/json",
    );
  };

  // Keep the feed scrolled to the newest entry while the analyst is at the bottom.
  const feedLen = view?.feed.length ?? 0;
  useEffect(() => {
    const el = feedRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [feedLen, tab, feedFilter]);

  /* --------------------------------------------------------------- render */
  if (!base || !engagement) {
    return (
      <div className="p-8 text-sm text-slate-300">
        Select a project and an approved assessment to open the live workflow.
      </div>
    );
  }
  if (loadError) {
    return (
      <div className="p-8">
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200" role="alert">
          Could not load the workflow: {loadError}
        </div>
      </div>
    );
  }
  if (!arch || !view || !live) {
    return (
      <div className="p-8 text-sm text-slate-400" role="status">
        Loading workflow architecture and recorded events…
      </div>
    );
  }

  const overall = overallStatus(view);
  const sel = arch.nodes.find((n) => n.id === selected) ?? null;
  const selRt = sel ? view.nodes[sel.id] : null;
  const correlations = Array.from(new Set(live.feed.map((e) => e.correlation_id).filter((x): x is string => Boolean(x))));
  const feed = view.feed.filter((e) => !feedFilter || e.correlation_id === feedFilter);
  const tabRows: Record<Tab, WorkflowEvent[]> = {
    activity: feed,
    errors: feed.filter((e) => e.status === "failed" || e.status === "denied" || e.error),
    approvals: feed.filter((e) => e.status === "awaiting_approval" || e.feedback === "analyst_input"),
    audit: feed.filter((e) => e.source === "audit"),
  };
  const pendingApprovals = (run?.follow_ups ?? []).filter((f) => f.status === "needs_approval");
  const groupsOrder: Array<[string, ArchNode[]]> = [
    ["Pipeline", arch.nodes.filter((n) => n.group === "pipeline" || n.group === "dispatch")],
    ["Specialist review agents", arch.nodes.filter((n) => n.group === "specialist")],
    ["Supporting components", arch.nodes.filter((n) => n.group === "support")],
  ];
  const streamTone = stream.status === "live" ? "green" : stream.status === "offline" ? "red" : "amber";
  const canPause = runStatus === "running";
  const canResume = runStatus === "paused" || runStatus === "awaiting_approval";
  const canCancel = runStatus !== null && !FINAL.has(runStatus);

  return (
    <div ref={shell} className="flex flex-col bg-[#0B0F19] text-slate-100 lg:h-[calc(100vh-49px)] lg:min-h-[640px]" data-testid="live-workflow">
      {/* ------------------------------------------------------------ toolbar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 bg-[#0E1420] px-3 py-2">
        <div className="mr-2 min-w-0">
          <div className="truncate text-sm font-semibold text-white" title={engagement.name}>
            {engagement.name}
          </div>
          <div className="flex items-center gap-1.5 text-[11px]" style={{ color: TONE_HEX[STATUS_META[overall.status].tone] }} aria-live="polite">
            <StatusIcon status={overall.status} className="h-3 w-3" />
            <span>{overall.text}</span>
          </div>
        </div>
        <div className="flex flex-wrap rounded-lg border border-slate-700 p-0.5" role="tablist" aria-label="Visualization mode">
          {(
            [
              ["architecture", "Architecture", <Boxes key="a" className="h-3.5 w-3.5" />],
              ["live", "Live execution", <Radio key="l" className="h-3.5 w-3.5" />],
              ["replay", "Execution replay", <History key="r" className="h-3.5 w-3.5" />],
            ] as Array<[Mode, string, React.ReactNode]>
          ).map(([m, text, icon]) => (
            <button
              key={m}
              type="button"
              role="tab"
              aria-selected={mode === m}
              onClick={() => {
                setMode(m);
                setPlaying(false);
              }}
              className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium ${
                mode === m ? "bg-[#00E5A0]/15 text-[#00E5A0]" : "text-slate-300 hover:text-white"
              }`}
            >
              {icon}
              {text}
            </button>
          ))}
        </div>
        {mode === "live" && (
          <Chip tone={streamTone} title={stream.detail}>
            <Radio className="h-3 w-3" /> stream {stream.status}
          </Chip>
        )}
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <label className="sr-only" htmlFor="wf-run">Orchestrator run</label>
          <select
            id="wf-run"
            className="max-w-[13rem] rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
            value={runId ?? ""}
            onChange={(e) => {
              userPickedRun.current = true;
              setRunId(e.target.value || null);
            }}
          >
            {runs.length === 0 && <option value="">No orchestrator runs</option>}
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.run_id.slice(0, 12)}… · {r.status}
              </option>
            ))}
          </select>
          <ToolButton onClick={() => act("/pause")} disabled={busy || !canPause} title={canPause ? "Pause at the next node boundary" : "Pause is available while the selected run is executing"}>
            <Pause className="h-3.5 w-3.5" /> Pause
          </ToolButton>
          <ToolButton onClick={() => act("/resume")} disabled={busy || !canResume} title="Resume (human-only); approvals are still enforced">
            <Play className="h-3.5 w-3.5" /> Resume
          </ToolButton>
          <ToolButton onClick={() => act("/cancel")} disabled={busy || !canCancel} title="Cancel the selected run" danger>
            <Square className="h-3.5 w-3.5" /> Cancel
          </ToolButton>
          <span className="mx-1 h-5 w-px bg-slate-700" aria-hidden />
          <ToolButton onClick={() => flow.fitView({ padding: 0.12, duration: 400 })} title="Fit diagram to screen">
            <Expand className="h-3.5 w-3.5" /> Fit
          </ToolButton>
          <ToolButton onClick={toggleFull} title="Full-screen mode">
            {full ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />} {full ? "Exit" : "Full screen"}
          </ToolButton>
          <ToolButton onClick={exportSvg} title="Export the diagram as SVG">
            <Download className="h-3.5 w-3.5" /> SVG
          </ToolButton>
          <ToolButton onClick={exportJson} title="Export a JSON snapshot of node states">
            <Download className="h-3.5 w-3.5" /> JSON
          </ToolButton>
        </div>
      </div>
      {actionMsg && (
        <div className="flex items-center justify-between border-b border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200" role="alert">
          {actionMsg}
          <button type="button" onClick={() => setActionMsg(null)} aria-label="Dismiss"><X className="h-3.5 w-3.5" /></button>
        </div>
      )}
      {mode === "replay" && (
        <div className="flex flex-wrap items-center gap-2 border-b border-violet-500/40 bg-[#7D5CFF]/15 px-3 py-1.5 text-xs text-violet-100" data-testid="replay-banner">
          <History className="h-3.5 w-3.5" />
          <strong>HISTORICAL REPLAY</strong>
          <span className="text-violet-200/80">Recorded events only. Nothing here is live and no controls act on the backend.</span>
          <select className="rounded border border-violet-400/40 bg-[#0B0F19] px-1.5 py-0.5 text-xs" value={replayCorr}
            onChange={(e) => setReplayCorr(e.target.value)} aria-label="Replay scope">
            <option value="">Entire assessment</option>
            {correlations.map((c) => <option key={c} value={c}>{c.slice(0, 18)}…</option>)}
          </select>
          <div className="ml-auto flex items-center gap-1">
            <ToolButton onClick={() => setReplayIdx((i) => Math.max(0, i - 1))} title="Step back"><StepBack className="h-3.5 w-3.5" /></ToolButton>
            <ToolButton onClick={() => setPlaying((p) => !p)} title={playing ? "Pause replay" : "Play replay"} disabled={replayEvents.length === 0}>
              {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            </ToolButton>
            <ToolButton onClick={() => setReplayIdx((i) => Math.min(replayEvents.length, i + 1))} title="Step forward"><StepForward className="h-3.5 w-3.5" /></ToolButton>
            <ToolButton onClick={() => setSpeed((s) => (s >= 8 ? 1 : s * 2))} title="Playback speed"><FastForward className="h-3.5 w-3.5" /> {speed}×</ToolButton>
            <input type="range" min={0} max={replayEvents.length} value={replayIdx} onChange={(e) => setReplayIdx(Number(e.target.value))}
              aria-label="Replay position" className="w-40 accent-[#7D5CFF]" />
            <span className="font-mono">{replayIdx}/{replayEvents.length}</span>
            {replayEvents[replayIdx - 1] && <span className="font-mono text-violet-200/80">{formatClock(replayEvents[replayIdx - 1].at)}</span>}
          </div>
        </div>
      )}
      {mode === "architecture" && (
        <div className="border-b border-slate-800 bg-[#131A26] px-3 py-1.5 text-[11px] text-slate-300">
          Architecture view: nodes show implementation maturity, not runtime status. {arch.notes.join(" ")} {arch.lab_validation.note}
        </div>
      )}

      {/* ------------------------------------------------------------ body */}
      <div className="grid grid-cols-1 lg:min-h-0 lg:flex-1 lg:grid-cols-[15rem_minmax(0,1fr)_21rem] lg:overflow-hidden">
        {/* left: registry + filters */}
        <aside className="order-2 max-h-[50vh] space-y-3 overflow-y-auto border-r border-slate-800 bg-[#0E1420] p-3 lg:order-1 lg:max-h-none" aria-label="Agent registry">
          <div className="space-y-1.5 rounded-xl border border-slate-800 bg-[#131A26] p-2.5 text-[11px]">
            <div className="font-semibold uppercase tracking-wider text-slate-400">Workflow filters</div>
            {(["pipeline", "specialist", "support"] as const).map((g) => (
              <label key={g} className="flex items-center gap-2 text-slate-200">
                <input type="checkbox" checked={groups[g]} onChange={(e) => setGroups({ ...groups, [g]: e.target.checked })} />
                {g === "pipeline" ? "Pipeline" : g === "specialist" ? "Specialist agents" : "Supporting components"}
              </label>
            ))}
            <label className="flex items-center gap-2 text-slate-200">
              <input type="checkbox" checked={onlyActive} onChange={(e) => setOnlyActive(e.target.checked)} disabled={mode === "architecture"} />
              Only nodes with activity
            </label>
          </div>
          {groupsOrder.map(([title, list]) => (
            <div key={title}>
              <div className="px-1 pb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{title}</div>
              <ul className="space-y-0.5">
                {list.map((n) => {
                  const rt = view.nodes[n.id];
                  const meta = mode === "architecture" ? MATURITY_META[n.maturity] : STATUS_META[rt.status];
                  return (
                    <li key={n.id}>
                      <button
                        type="button"
                        onClick={() => {
                          setSelected(n.id);
                          const p = positions[n.id];
                          if (p) flow.setCenter(p.x + 125, p.y + NODE_H / 2, { zoom: 0.9, duration: 400 });
                        }}
                        className={`flex w-full items-center gap-2 rounded-lg px-2 py-1 text-left text-[11px] ${
                          selected === n.id ? "bg-[#00E5A0]/10 text-white" : "text-slate-300 hover:bg-slate-800/70"
                        }`}
                      >
                        <AgentIcon icon={n.icon} className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        <span className="min-w-0 flex-1 truncate">{n.name}</span>
                        <span className="flex shrink-0 items-center gap-1" style={{ color: TONE_HEX[meta.tone] }}>
                          {mode === "architecture" ? null : <StatusIcon status={rt.status} className="h-3 w-3" />}
                          <span className="text-[10px]">{meta.label}</span>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </aside>

        {/* center: diagram */}
        <section className="order-1 h-[65vh] min-h-[420px] lg:order-2 lg:h-auto" aria-label="Workflow diagram">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            onNodesChange={onNodesChange}
            onNodeClick={(_, n) => setSelected(n.id)}
            fitView
            fitViewOptions={{ padding: 0.12 }}
            minZoom={0.15}
            maxZoom={1.6}
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable
            proOptions={{ hideAttribution: true }}
            colorMode="dark"
            style={{ background: "#0B0F19" }}
          >
            <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#1E293B" />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              style={{ background: "#131A26" }}
              maskColor="rgba(11,15,25,0.7)"
              nodeColor={(n) => {
                const d = n.data as AgentNodeData;
                return mode === "architecture" ? TONE_HEX[MATURITY_META[d.arch.maturity].tone] : TONE_HEX[STATUS_META[d.rt.status].tone];
              }}
            />
          </ReactFlow>
        </section>

        {/* right: details */}
        <aside className="order-3 overflow-y-auto border-l border-slate-800 bg-[#0E1420] p-3" aria-label="Selected agent details">
          {sel && selRt ? (
            <DetailPanel node={sel} rt={selRt} feed={view.feed} run={mode === "live" ? run : null} mode={mode} />
          ) : (
            <p className="text-xs text-slate-400">Select a node to see its details.</p>
          )}
        </aside>
      </div>

      {/* ------------------------------------------------------------ bottom */}
      <section className="flex h-56 shrink-0 flex-col border-t border-slate-800 bg-[#0E1420]" aria-label="Execution feed">
        <div className="flex flex-wrap items-center gap-1 border-b border-slate-800 px-3 py-1">
          {(["activity", "errors", "approvals", "audit"] as Tab[]).map((t) => (
            <button key={t} type="button" onClick={() => setTab(t)} aria-pressed={tab === t}
              className={`rounded-md px-2 py-0.5 text-xs ${tab === t ? "bg-slate-800 text-white" : "text-slate-400 hover:text-slate-100"}`}>
              {t === "activity" ? "Live activity" : t === "errors" ? "Errors" : t === "approvals" ? "Approval requests" : "Audit events"}
              <span className="ml-1 text-[10px] text-slate-500">{t === "approvals" ? pendingApprovals.length || tabRows[t].length : tabRows[t].length}</span>
            </button>
          ))}
          <select className="ml-auto rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px]" value={feedFilter}
            onChange={(e) => setFeedFilter(e.target.value)} aria-label="Filter feed by run or wave">
            <option value="">All runs and waves</option>
            {correlations.map((c) => <option key={c} value={c}>{c.slice(0, 18)}…</option>)}
          </select>
          {mode === "replay" && <Chip tone="violet"><History className="h-3 w-3" /> replay</Chip>}
        </div>
        {tab === "approvals" && mode === "live" && pendingApprovals.length > 0 && (
          <div className="space-y-1 border-b border-slate-800 px-3 py-1.5">
            {pendingApprovals.map((f) => (
              <div key={f.request_id} className="flex flex-wrap items-center gap-2 text-[11px]">
                <Chip tone="amber">awaiting approval</Chip>
                <span className="truncate font-mono text-slate-300">{f.target}</span>
                <button type="button" className="rounded border border-emerald-500/50 px-1.5 py-0.5 text-emerald-200 disabled:opacity-50" disabled={busy}
                  onClick={() => act("/approve", { request_id: f.request_id })}>
                  <Check className="inline h-3 w-3" /> Approve
                </button>
                {rejectFor === f.request_id ? (
                  <span className="flex items-center gap-1">
                    <input className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px]" placeholder="Reason (min 3 chars)"
                      value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} aria-label="Rejection reason" />
                    <button type="button" className="rounded border border-rose-500/50 px-1.5 py-0.5 text-rose-200 disabled:opacity-50"
                      disabled={busy || rejectReason.trim().length < 3}
                      onClick={async () => {
                        await act("/reject", { request_id: f.request_id, reason: rejectReason.trim() });
                        setRejectFor(null);
                        setRejectReason("");
                      }}>Confirm reject</button>
                  </span>
                ) : (
                  <button type="button" className="rounded border border-rose-500/50 px-1.5 py-0.5 text-rose-200" onClick={() => setRejectFor(f.request_id)}>
                    <Ban className="inline h-3 w-3" /> Reject
                  </button>
                )}
              </div>
            ))}
            <p className="text-[10px] text-slate-500">The approver must be a different human with the action-approver role; the backend enforces this.</p>
          </div>
        )}
        <div ref={feedRef} onScroll={(e) => {
            const el = e.currentTarget;
            stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          }} className="min-h-0 flex-1 overflow-y-auto px-3 py-1 font-mono text-[11px]" role="log" aria-label="Chronological execution feed" data-last-seq={view.lastSeq}>
          {tabRows[tab].length === 0 ? (
            <p className="py-3 font-sans text-xs text-slate-500">
              {mode === "replay" ? "Press play or step forward to replay recorded events." : "No recorded events in this view yet."}
            </p>
          ) : (
            tabRows[tab].slice(-400).map((e) => {
              const name = arch.nodes.find((n) => n.id === e.agent_id)?.name ?? e.agent_id;
              const tone = TONE_HEX[STATUS_META[e.status].tone];
              return (
                <button key={e.event_id} type="button" onClick={() => setSelected(e.agent_id)}
                  className="flex w-full items-start gap-2 rounded px-1 py-0.5 text-left hover:bg-slate-800/60">
                  <span className="shrink-0 text-slate-500">[{formatClock(e.at)}]</span>
                  <span className="w-44 shrink-0 truncate text-slate-200">{name}</span>
                  <span className="flex w-40 shrink-0 items-center gap-1 truncate" style={{ color: tone }}>
                    <StatusIcon status={e.status} className="h-3 w-3" /> {e.label}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-sans text-slate-400" title={e.summary}>
                    {e.summary}
                    {e.duration_ms !== null && <span className="text-slate-500"> · {formatDuration(e.duration_ms)}</span>}
                    {e.error && <span className="text-rose-300"> · {e.error}</span>}
                  </span>
                  <span className="shrink-0 text-[10px] text-slate-600">{e.source}#{e.seq}</span>
                </button>
              );
            })
          )}
        </div>
      </section>
      <div className="sr-only" aria-live="polite">
        {mode === "live" && live.latest ? `${live.latest.agent_id}: ${live.latest.label}` : ""}
      </div>
    </div>
  );
};

const ToolButton: React.FC<{
  onClick: () => void;
  disabled?: boolean;
  title: string;
  danger?: boolean;
  children: React.ReactNode;
}> = ({ onClick, disabled, title, danger, children }) => (
  <button
    type="button"
    onClick={onClick}
    disabled={disabled}
    title={title}
    aria-label={title}
    className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
      danger ? "border-rose-500/40 text-rose-200 hover:bg-rose-500/10" : "border-slate-700 text-slate-200 hover:bg-slate-800"
    }`}
  >
    {children}
  </button>
);

const Section: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div className="space-y-1">
    <h3 className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{title}</h3>
    <div className="text-[11px] text-slate-300">{children}</div>
  </div>
);

const DetailPanel: React.FC<{
  node: ArchNode;
  rt: WorkflowState["nodes"][string];
  feed: WorkflowEvent[];
  run: RunView | null;
  mode: Mode;
}> = ({ node, rt, feed, run, mode }) => {
  const meta = STATUS_META[rt.status];
  const mat = MATURITY_META[node.maturity];
  const recent = feed.filter((e) => e.agent_id === node.id).slice(-10).reverse();
  const kinds = AGENT_TASKS[node.id] ?? [];
  const tasks = (run?.tasks ?? []).filter((t) => kinds.includes(t.kind));
  const knowledge = node.id === "rag" || node.id === "planning" || node.id === "orchestrator" ? run?.knowledge ?? {} : {};
  const refs = Object.values(knowledge).flat();
  return (
    <div className="space-y-3" data-testid="wf-detail">
      <div className="flex items-start gap-2">
        <span className="rounded-lg p-1.5" style={{ background: `${TONE_HEX[meta.tone]}22`, color: TONE_HEX[meta.tone] }}>
          <AgentIcon icon={node.icon} className="h-4 w-4" />
        </span>
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-white">{node.name}</h2>
          <div className="mt-0.5 flex flex-wrap gap-1">
            {mode !== "architecture" && (
              <Chip tone={meta.tone}><StatusIcon status={rt.status} className="h-3 w-3" /> {statusText(rt)}</Chip>
            )}
            <Chip tone={mat.tone} title={node.maturity_note}>{mat.label}</Chip>
          </div>
        </div>
      </div>
      {node.maturity_note && <p className="rounded-lg border border-slate-800 bg-[#131A26] p-2 text-[11px] text-slate-300">{node.maturity_note}</p>}
      <Section title="Responsibility">{node.responsibility}</Section>
      <Section title="Execution statistics">
        <div className="grid grid-cols-2 gap-1">
          <span>Events: {rt.events}</span>
          <span className={rt.errors ? "text-rose-300" : ""}>Errors: {rt.errors}</span>
          <span>Last step: {formatDuration(rt.lastDurationMs)}</span>
          <span>Total: {formatDuration(rt.totalDurationMs)}</span>
          <span>Evidence refs: {rt.evidence.length}</span>
          <span>Task: {rt.last?.task_id ? rt.last.task_id.slice(0, 14) : "—"}</span>
        </div>
      </Section>
      <Section title="Approved capabilities">
        {node.capabilities.length === 0 ? "None (uses no catalogued capability directly)" : (
          <ul className="space-y-0.5">
            {node.capabilities.map((c) => (
              <li key={c.id} className="flex items-center justify-between font-mono">
                {c.id} <Chip tone={c.enabled ? "green" : "amber"}>{c.enabled ? "enabled" : "disabled"}</Chip>
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title="Assigned SKILL.md files">
        {node.skills.length ? node.skills.map((s) => <div key={s} className="font-mono">skills/{s}/SKILL.md</div>) : "None"}
      </Section>
      <Section title="Model configuration">{node.model}</Section>
      {refs.length > 0 && (
        <Section title="Retrieved knowledge references">
          <ul className="space-y-0.5">
            {refs.slice(0, 8).map((r) => (
              <li key={r.chunk_id} className="truncate" title={r.chunk_id}>{r.document} <span className="text-slate-500">[{r.locator}]</span></li>
            ))}
          </ul>
        </Section>
      )}
      {node.id === "orchestrator" && run && (
        <Section title="Structured decision summaries">
          <ul className="space-y-1">
            {run.plan_history.map((p) => (
              <li key={p.iteration}>Iteration {p.iteration}: {p.why} · +{p.added.length} task(s){p.rejected ? ` · ${p.rejected.length} rejected` : ""}</li>
            ))}
            {run.adaptations.map((a, i) => (
              <li key={i} className="text-violet-200">Adaptation ({a.kind}): {a.change}</li>
            ))}
            {run.status_reason && <li className="text-slate-400">Status: {run.status} — {run.status_reason}</li>}
          </ul>
        </Section>
      )}
      {node.id === "governance" && run && run.follow_ups.length > 0 && (
        <Section title="Structured decision summaries">
          <ul className="space-y-0.5">
            {run.follow_ups.map((f) => (
              <li key={f.request_id} className="truncate" title={f.reasons.join(", ")}>{f.status} · <span className="font-mono">{f.target}</span></li>
            ))}
          </ul>
        </Section>
      )}
      {node.id === "planning" && run && run.recommendations.length > 0 && (
        <Section title="Structured decision summaries">
          <ul className="space-y-0.5">
            {run.recommendations.slice(0, 6).map((r) => (
              <li key={`${r.feature}-${r.test_case_id}`} className="truncate">{r.test_case_id}: {r.title} <span className="text-slate-500">({r.feature})</span></li>
            ))}
          </ul>
        </Section>
      )}
      {tasks.length > 0 && (
        <Section title="Tasks · sanitized inputs and outputs">
          <ul className="space-y-1">
            {tasks.map((t) => (
              <li key={t.id} className="rounded border border-slate-800 p-1.5">
                <div className="flex justify-between font-mono"><span>{t.id} · {t.kind}</span><span>{t.state}</span></div>
                <div className="text-slate-400">
                  in: {Object.entries(t.inputs ?? {}).filter(([k]) => SAFE_INPUT_KEYS.has(k)).map(([k, v]) => `${k}=${String(v)}`).join(", ") || "—"}
                </div>
                <div className="text-slate-400">
                  out: {Object.entries(t.result ?? {}).filter(([, v]) => typeof v === "number").map(([k, v]) => `${k}=${String(v)}`).join(", ") || t.reason || "—"}
                </div>
              </li>
            ))}
          </ul>
        </Section>
      )}
      <Section title="Evidence references">
        {rt.evidence.length === 0 ? "None recorded" : (
          <ul className="max-h-24 space-y-0.5 overflow-y-auto font-mono">
            {rt.evidence.slice(-12).map((r) => <li key={r} className="truncate">{r}</li>)}
          </ul>
        )}
        <p className="mt-1 text-[10px] text-slate-500">Identifiers only. Candidates are unconfirmed until independent audit and human review.</p>
      </Section>
      <Section title="Recent execution events">
        {recent.length === 0 ? "No events recorded" : (
          <ul className="space-y-1">
            {recent.map((e) => (
              <li key={e.event_id} className="rounded border border-slate-800 p-1.5">
                <div className="flex items-center justify-between gap-1">
                  <span style={{ color: TONE_HEX[STATUS_META[e.status].tone] }} className="flex items-center gap-1">
                    <StatusIcon status={e.status} className="h-3 w-3" /> {e.label}
                  </span>
                  <span className="font-mono text-[10px] text-slate-500">{formatClock(e.at)}</span>
                </div>
                <div className="text-slate-400">{e.summary}</div>
                {e.prev_status && <div className="text-[10px] text-slate-500">{e.prev_status} → {e.status}{e.duration_ms !== null ? ` · ${formatDuration(e.duration_ms)}` : ""}</div>}
                {e.error && <div className="text-rose-300">{e.error}</div>}
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title="Implementation">
        {node.implementation.map((p) => <div key={p} className="truncate font-mono text-slate-400">{p}</div>)}
      </Section>
      {ACTIVE.has(rt.status) && <p className="text-[10px] text-cyan-300">This node is running now.</p>}
    </div>
  );
};


