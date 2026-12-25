import React, { useEffect, useMemo, useRef, useState } from "react";
import { Filter } from "lucide-react";
import { StatusIcon } from "./AgentNode.tsx";
import {
  CATEGORY_LABEL,
  DEFAULT_FILTER,
  categoryOf,
  filterFeed,
  levelOf,
  sinceFor,
  type FeedCategory,
  type FeedFilter,
  type FeedLevel,
} from "./feed.ts";
import { STATUS_META, TONE_HEX, formatClock, formatDuration, type Architecture, type WorkflowEvent } from "./model.ts";

const WINDOWS: Array<[string, number | null]> = [
  ["All time", null],
  ["Last 15 min", 15 * 60_000],
  ["Last hour", 3_600_000],
  ["Last 24 h", 86_400_000],
];

/**
 * Chronological feed of recorded workflow events with agent, level, category and time
 * filters. Rows come straight from backend events (or a labelled recorded replay).
 */
export const ActivityFeed: React.FC<{
  arch: Architecture;
  events: readonly WorkflowEvent[];
  onSelectAgent?: (id: string) => void;
  className?: string;
  compact?: boolean;
}> = ({ arch, events, onSelectAgent, className = "", compact = false }) => {
  const [f, setF] = useState<FeedFilter>(DEFAULT_FILTER);
  const [win, setWin] = useState<number | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const stick = useRef(true);

  const names = useMemo(() => Object.fromEntries(arch.nodes.map((n) => [n.id, n.name])), [arch]);
  const agents = useMemo(() => Array.from(new Set(events.map((e) => e.agent_id))).sort(), [events]);
  const rows = useMemo(() => filterFeed(events, { ...f, since: sinceFor(events, win) }), [events, f, win]);
  const hidden = useMemo(
    () => (f.hideRetrievals && !f.category ? events.filter((e) => categoryOf(e) === "knowledge_retrieval").length : 0),
    [events, f.hideRetrievals, f.category],
  );
  const shown = rows.slice(-300);

  useEffect(() => {
    const el = ref.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [shown.length, f, win]);

  const sel = "rounded-md border border-slate-700 bg-slate-950 px-1.5 py-1 text-[11px] text-slate-200";
  return (
    <div className={`flex min-h-0 flex-col ${className}`}>
      <div className="flex flex-wrap items-center gap-1.5 pb-2" aria-label="Feed filters">
        <Filter className="h-3.5 w-3.5 text-slate-500" aria-hidden />
        <select className={sel} value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} aria-label="Filter by agent">
          <option value="">All agents</option>
          {agents.map((a) => <option key={a} value={a}>{names[a] ?? a}</option>)}
        </select>
        <select className={sel} value={f.level} onChange={(e) => setF({ ...f, level: e.target.value as FeedLevel | "" })} aria-label="Filter by level"
          title="Workflow events carry no severity; level is derived from status (failed or denied = error, blocked or awaiting approval = warning).">
          <option value="">All levels</option>
          <option value="error">Errors</option>
          <option value="warning">Warnings</option>
          <option value="info">Info</option>
        </select>
        <select className={sel} value={f.category} onChange={(e) => setF({ ...f, category: e.target.value as FeedCategory | "" })} aria-label="Filter by event type">
          <option value="">All event types</option>
          {(Object.keys(CATEGORY_LABEL) as FeedCategory[]).map((c) => <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>)}
        </select>
        <select className={sel} value={win === null ? "" : String(win)} onChange={(e) => setWin(e.target.value ? Number(e.target.value) : null)}
          aria-label="Filter by time" title="Measured back from the newest recorded event">
          {WINDOWS.map(([l, v]) => <option key={l} value={v === null ? "" : String(v)}>{l}</option>)}
        </select>
        {hidden > 0 && (
          <button type="button" className="text-[11px] text-slate-400 underline-offset-2 hover:text-slate-200 hover:underline"
            onClick={() => setF({ ...f, hideRetrievals: false })}>
            +{hidden} knowledge retrievals hidden
          </button>
        )}
        {!f.hideRetrievals && (
          <button type="button" className="text-[11px] text-slate-400 hover:text-slate-200" onClick={() => setF({ ...f, hideRetrievals: true })}>
            Hide retrievals
          </button>
        )}
        <span className="ml-auto text-[10px] text-slate-500">{rows.length} of {events.length}</span>
      </div>
      <div
        ref={ref}
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
        className="min-h-0 flex-1 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/50 py-1"
        role="log"
        aria-label="Activity feed"
        data-testid="activity-feed"
        data-last-seq={events.length ? events[events.length - 1].seq : 0}
      >
        {shown.length === 0 ? (
          <p className="px-3 py-3 text-xs text-slate-500">No recorded events match these filters.</p>
        ) : (
          shown.map((e) => <FeedRow key={e.event_id} e={e} name={names[e.agent_id] ?? e.agent_id} compact={compact} onSelect={onSelectAgent} />)
        )}
      </div>
    </div>
  );
};

const LEVEL_DOT: Record<FeedLevel, string> = { info: "bg-slate-600", warning: "bg-amber-400", error: "bg-rose-500" };

const FeedRow: React.FC<{ e: WorkflowEvent; name: string; compact: boolean; onSelect?: (id: string) => void }> = ({
  e,
  name,
  compact,
  onSelect,
}) => {
  const tone = TONE_HEX[STATUS_META[e.status].tone];
  const level = levelOf(e);
  return (
    <button
      type="button"
      onClick={() => onSelect?.(e.agent_id)}
      className="flex w-full items-start gap-2 px-2.5 py-1 text-left text-[11px] hover:bg-slate-800/50"
      data-level={level}
    >
      <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${LEVEL_DOT[level]}`} aria-label={level} />
      <span className="shrink-0 font-mono text-slate-500">{formatClock(e.at)}</span>
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-x-2">
          <span className="font-medium text-slate-100">{name}</span>
          <span className="flex items-center gap-1" style={{ color: tone }}>
            <StatusIcon status={e.status} className="h-3 w-3" /> {e.label}
          </span>
          <span className="text-[10px] text-slate-500">{CATEGORY_LABEL[categoryOf(e)]}</span>
        </span>
        {!compact && (
          <span className="block truncate text-slate-400" title={e.summary}>
            {e.summary}
            {e.duration_ms !== null && <span className="text-slate-500"> · {formatDuration(e.duration_ms)}</span>}
            {e.error && <span className="text-rose-300"> · {e.error}</span>}
          </span>
        )}
      </span>
    </button>
  );
};
