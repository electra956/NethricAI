import React from "react";
import { AgentIcon } from "../workflow/AgentNode.tsx";
import { MaturityBadge, StatusBadge, Chip } from "../design/ui.tsx";
import { ACTIVE, formatClock, formatDuration, statusText, type ArchNode, type NodeRuntime, type WorkflowEvent } from "../workflow/model.ts";
import { CAPABILITY_LABEL, capabilityOf } from "./categories.ts";

const Row: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-2 border-b border-slate-800/70 py-1.5 text-[12px]">
    <dt className="text-slate-400">{label}</dt>
    <dd className="min-w-0 text-slate-200">{children}</dd>
  </div>
);

const none = <span className="text-slate-500">Not recorded</span>;

/**
 * Agent details from recorded data only: catalog entry, node runtime and the agent's own
 * workflow events. Fields with no backing data say "Not recorded".
 */
export const AgentDetail: React.FC<{
  node: ArchNode;
  rt: NodeRuntime | undefined;
  feed: readonly WorkflowEvent[];
  /** Feature ids linked to this agent's candidates (from the findings list), if known. */
  features?: string[];
  /** Short result lines (e.g. candidate titles) produced by this agent, if known. */
  results?: string[];
}> = ({ node, rt, feed, features, results }) => {
  const mine = feed.filter((e) => e.agent_id === node.id);
  const lastStart = [...mine].reverse().find((e) => ACTIVE.has(e.status));
  const policy = mine.filter((e) => e.status === "denied" || e.status === "blocked" || e.status === "awaiting_approval" || e.kind === "audit:policy.decision");
  const errors = mine.filter((e) => e.error || e.status === "failed");
  const lastDone = [...mine].reverse().find((e) => e.status === "completed");
  const cap = capabilityOf(node);
  const running = rt && ACTIVE.has(rt.status);

  return (
    <div className="space-y-3" data-testid="agent-detail">
      <div className="flex items-start gap-2.5">
        <span className="rounded-lg bg-slate-800 p-2 text-slate-200">
          <AgentIcon icon={node.icon} className="h-4 w-4" />
        </span>
        <div className="min-w-0">
          <div className="text-sm font-semibold text-white">{node.name}</div>
          <div className="mt-1 flex flex-wrap gap-1">
            {rt && <StatusBadge status={rt.status} text={statusText(rt)} />}
            <MaturityBadge maturity={node.maturity} title={node.maturity_note} />
            <Chip tone={cap === "gaps_only" ? "amber" : "gray"}>{CAPABILITY_LABEL[cap]}</Chip>
          </div>
        </div>
      </div>
      <p className="text-[12px] leading-relaxed text-slate-300">{node.responsibility}</p>
      {node.maturity_note && <p className="rounded-md border border-slate-800 bg-slate-950/60 p-2 text-[11px] text-slate-400">{node.maturity_note}</p>}
      <dl>
        <Row label="Current task">
          {running && rt?.last ? (
            <span>{rt.last.label}{rt.last.task_id && <span className="font-mono text-slate-400"> · {rt.last.task_id.slice(0, 16)}</span>}</span>
          ) : (
            <span className="text-slate-500">None running</span>
          )}
        </Row>
        <Row label="Model">{node.model}</Row>
        <Row label="Assigned features">
          {features === undefined ? none : features.length === 0 ? <span className="text-slate-500">None linked</span> : (
            <span className="font-mono text-[11px]">{features.slice(0, 8).join(", ")}{features.length > 8 ? ` +${features.length - 8}` : ""}</span>
          )}
        </Row>
        <Row label="Started">{lastStart ? formatClock(lastStart.at) : none}</Row>
        <Row label="Duration">
          {rt && rt.events > 0 ? `${formatDuration(rt.lastDurationMs)} last · ${formatDuration(rt.totalDurationMs)} total` : none}
        </Row>
        <Row label="Events">{rt ? rt.events : 0}</Row>
        <Row label="Evidence refs">
          {rt && rt.evidence.length > 0 ? (
            <span className="block max-h-20 overflow-y-auto font-mono text-[11px]">{rt.evidence.slice(-8).join(", ")}</span>
          ) : none}
        </Row>
        <Row label="Policy decisions">
          {policy.length === 0 ? <span className="text-slate-500">None recorded for this agent</span> : (
            <ul className="space-y-0.5">
              {policy.slice(-5).map((e) => <li key={e.event_id}>{e.label} <span className="text-slate-500">· {formatClock(e.at)}</span></li>)}
            </ul>
          )}
        </Row>
        <Row label="Errors">
          {errors.length === 0 ? <span className="text-slate-500">None</span> : (
            <ul className="space-y-0.5 text-rose-300">{errors.slice(-5).map((e) => <li key={e.event_id}>{e.error ?? e.label}</li>)}</ul>
          )}
        </Row>
        <Row label="Results">
          {results && results.length > 0 ? (
            <ul className="space-y-0.5">{results.slice(0, 6).map((r) => <li key={r} className="truncate" title={r}>{r}</li>)}</ul>
          ) : lastDone ? lastDone.summary : none}
        </Row>
        <Row label="Capabilities">
          {node.capabilities.length === 0 ? <span className="text-slate-500">None</span> : node.capabilities.map((c) => (
            <Chip key={c.id} tone={c.enabled ? "green" : "gray"} className="mr-1">{c.id} · {c.enabled ? "enabled" : "disabled"}</Chip>
          ))}
        </Row>
      </dl>
      <p className="text-[10px] text-slate-500">Candidates stay unconfirmed until independent audit and human review.</p>
    </div>
  );
};
