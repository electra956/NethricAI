import React, { memo } from "react";
import { Handle, Position, type NodeProps } from "@xyflow/react";
import {
  Ban,
  BookOpen,
  Bot,
  BrainCircuit,
  CheckCheck,
  ChevronDown,
  ChevronUp,
  Circle,
  CircleCheck,
  CircleDot,
  CirclePause,
  CircleX,
  Clock,
  Code,
  Cookie,
  Cpu,
  Database,
  Eye,
  FileText,
  Gauge,
  Globe,
  Hourglass,
  KeyRound,
  ListChecks,
  LoaderCircle,
  Lock,
  Network,
  OctagonAlert,
  Plug,
  Radar,
  Route,
  Scale,
  ScrollText,
  Search,
  Server,
  Settings,
  Share2,
  Shield,
  ShieldX,
  SkipForward,
  Split,
  Target,
  Upload,
  Workflow,
  Wrench,
} from "lucide-react";
import {
  MATURITY_META,
  STATUS_META,
  TONE_HEX,
  formatDuration,
  type AgentStatus,
  type ArchNode,
  type NodeRuntime,
} from "./model.ts";

const ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  target: Target, shield: Shield, workflow: Workflow, radar: Radar, globe: Globe, network: Network,
  list: ListChecks, split: Split, check: CheckCheck, scale: Scale, gauge: Gauge, file: FileText,
  cpu: Cpu, scroll: ScrollText, book: BookOpen, wrench: Wrench, search: Search, share: Share2,
  database: Database, key: KeyRound, cookie: Cookie, lock: Lock, plug: Plug, settings: Settings,
  eye: Eye, code: Code, server: Server, upload: Upload, route: Route, bot: Bot,
};

const STATUS_ICONS: Record<AgentStatus, React.ComponentType<{ className?: string }>> = {
  idle: Circle, queued: Clock, unavailable: Ban, skipped: SkipForward, cancelled: CircleX,
  ready: CircleDot, planning: BrainCircuit, executing: LoaderCircle, completed: CircleCheck,
  awaiting_approval: Hourglass, blocked: CirclePause, failed: OctagonAlert, denied: ShieldX,
};

export const AgentIcon: React.FC<{ icon: string; className?: string }> = ({ icon, className }) => {
  const I = ICONS[icon] ?? Bot;
  return <I className={className} />;
};

export const StatusIcon: React.FC<{ status: AgentStatus; className?: string }> = ({ status, className }) => {
  const I = STATUS_ICONS[status];
  return <I className={`${className ?? ""} ${status === "executing" ? "animate-spin" : ""}`} aria-hidden />;
};

export interface AgentNodeData extends Record<string, unknown> {
  arch: ArchNode;
  rt: NodeRuntime;
  mode: "architecture" | "live" | "replay";
  selected: boolean;
  expanded: boolean;
  onToggle: (id: string) => void;
}

const handle = "!h-2 !w-2 !border-0 !bg-slate-600";

function AgentNodeImpl({ data }: NodeProps) {
  const { arch, rt, mode, selected, expanded, onToggle } = data as AgentNodeData;
  const archMode = mode === "architecture";
  const meta = archMode ? MATURITY_META[arch.maturity] : STATUS_META[rt.status];
  const color = TONE_HEX[meta.tone];
  const active = !archMode && (rt.status === "planning" || rt.status === "executing");
  const last = rt.last;
  const label = archMode ? meta.label : rt.label && rt.label !== meta.label ? `${meta.label} · ${rt.label}` : meta.label;
  return (
    <div
      className={`wf-node relative rounded-2xl border bg-[#131A26] text-left shadow-lg transition-[box-shadow,border-color] duration-500 ${
        selected ? "ring-2 ring-[#00E5A0]/70" : ""
      }`}
      style={{
        width: 250,
        borderColor: `${color}b3`,
        boxShadow: active ? `0 0 0 1px ${color}, 0 0 22px ${color}55` : undefined,
      }}
      data-status={archMode ? arch.maturity : rt.status}
      data-testid={`wf-node-${arch.id}`}
    >
      <Handle type="target" position={Position.Top} id="t" className={handle} />
      <Handle type="target" position={Position.Left} id="l" className={handle} />
      <Handle type="target" position={Position.Right} id="r" className={handle} />
      <Handle type="source" position={Position.Bottom} id="b" className={handle} />
      <Handle type="source" position={Position.Left} id="ls" className={handle} style={{ top: "70%" }} />
      <Handle type="source" position={Position.Right} id="rs" className={handle} style={{ top: "70%" }} />
      <div className="h-1 rounded-t-2xl" style={{ background: color, opacity: archMode ? 0.5 : 0.9 }} />
      <div className="space-y-1.5 p-3">
        <div className="flex items-start gap-2">
          <span className="mt-0.5 rounded-lg p-1.5" style={{ background: `${color}1f`, color }}>
            <AgentIcon icon={arch.icon} className="h-4 w-4" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="truncate text-[13px] font-semibold text-slate-50" title={arch.name}>{arch.name}</div>
            <div className="flex items-center gap-1 text-[11px] font-medium" style={{ color }}>
              {archMode ? <Circle className="h-3 w-3" aria-hidden /> : <StatusIcon status={rt.status} className="h-3 w-3" />}
              <span className="truncate">{label}</span>
            </div>
          </div>
          <button
            type="button"
            className="nodrag rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label={expanded ? `Collapse ${arch.name}` : `Expand ${arch.name}`}
            onClick={(e) => {
              e.stopPropagation();
              onToggle(arch.id);
            }}
          >
            {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
        </div>
        <p className={`text-[11px] leading-snug text-slate-300 ${expanded ? "" : "line-clamp-2"}`}>
          {archMode ? arch.responsibility : rt.summary}
        </p>
        {!archMode && (
          <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[10px] text-slate-400">
            <span title="Measured execution duration of the last finished step">⏱ {formatDuration(rt.lastDurationMs)}</span>
            <span>evidence {rt.evidence.length}</span>
            {rt.errors > 0 && <span className="font-semibold text-[#FCA5A5]">⚠ {rt.errors} error{rt.errors === 1 ? "" : "s"}</span>}
          </div>
        )}
        {(expanded || archMode) && (
          <div className="space-y-0.5 border-t border-slate-800 pt-1.5 text-[10px] text-slate-400">
            <div className="truncate" title={arch.model}>Model: {arch.model}</div>
            {expanded && last?.task_id && <div className="truncate font-mono">task {last.task_id}</div>}
            {expanded && last?.error && <div className="text-[#FCA5A5]">Error: {last.error}</div>}
            {expanded && last?.status === "awaiting_approval" && <div className="text-[#FCD34D]">Approval: needs a human decision</div>}
            {arch.maturity !== "operational" && (
              <div style={{ color: TONE_HEX[MATURITY_META[arch.maturity].tone] }}>{MATURITY_META[arch.maturity].label}</div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export const AgentNode = memo(AgentNodeImpl);
