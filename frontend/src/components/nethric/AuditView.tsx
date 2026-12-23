import React, { useMemo, useState } from "react";
import { apiFetch } from "../../api.ts";
import type { Project } from "../../types.ts";
import { Guard, NeedEngagement, PageHeader, Pill, When, label, useLoad } from "./kit.tsx";
import type { AuditEventJson } from "./types.ts";

interface AuditPage {
  chain_verified: boolean;
  problems: string[];
  integrity_note: string;
  events: AuditEventJson[];
}

const GROUPS: Record<string, string[]> = {
  all: [],
  decisions: ["policy.decision", "approval", "execution"],
  agents: ["orchestrator", "review", "candidate"],
  findings: ["finding", "audit"],
  reports: ["report"],
  access: ["auth", "capability", "member", "engagement"],
};

const actorTone = (k: string) => (k === "human" ? "ok" : k === "agent" ? "info" : "muted");

export const AuditView: React.FC<{ project: Project | null }> = ({ project }) => {
  const page = useLoad<AuditPage | null>(
    () => (project ? apiFetch<AuditPage>(`/api/v1/projects/${project.id}/audit`) : Promise.resolve(null)),
    [project?.id],
  );
  const [group, setGroup] = useState("all");
  const events = useMemo(() => {
    const ev = page.data?.events ?? [];
    const keys = GROUPS[group];
    return keys.length ? ev.filter((e) => keys.some((k) => e.action.includes(k))) : ev;
  }, [page.data, group]);

  if (!project) return <NeedEngagement />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Audit timeline"
        subtitle="Signed, hash-chained record of every decision, approval, execution, review and export in this project. Newest first."
        actions={<button type="button" className="btn-secondary !py-1.5 text-xs" onClick={page.reload}>Refresh</button>}
      />
      <Guard load={page}>
        {(p) =>
          p && (
            <div className="space-y-4">
              <div className={`flex flex-wrap items-center gap-2 rounded-lg border px-3 py-2 text-xs ${p.chain_verified ? "border-cyan-400/40 bg-cyan-400/5 text-cyan-100" : "border-rose-400/50 bg-rose-500/10 text-rose-100"}`}>
                <Pill tone={p.chain_verified ? "ok" : "bad"}>{p.chain_verified ? "chain verified" : "chain problems"}</Pill>
                {p.integrity_note}
                {p.problems.map((x) => <div key={x}>• {x}</div>)}
              </div>
              <div className="flex flex-wrap gap-1">
                {Object.keys(GROUPS).map((g) => (
                  <button key={g} type="button" onClick={() => setGroup(g)}
                    className={`rounded-md px-2.5 py-1 text-xs ${group === g ? "bg-cyan-400/15 text-cyan-200" : "text-slate-400 hover:bg-slate-800"}`}>
                    {g}
                  </button>
                ))}
                <span className="ml-auto self-center text-[11px] text-slate-500">{events.length} events</span>
              </div>
              {events.length === 0 ? (
                <p className="text-xs text-slate-400">No events in this group.</p>
              ) : (
                <ol className="relative space-y-0 border-l border-slate-800 pl-5">
                  {events.slice(0, 400).map((e) => (
                    <li key={e.event_id} className="relative pb-3 text-xs">
                      <span className={`absolute -left-[25px] top-1.5 h-2 w-2 rounded-full ${e.actor_kind === "human" ? "bg-cyan-400" : e.actor_kind === "agent" ? "bg-violet-400" : "bg-slate-500"}`} />
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-slate-200">{e.action}</span>
                        <Pill tone={e.outcome.includes("den") || e.outcome.includes("refus") || e.outcome.includes("reject") ? "bad" : "muted"}>{label(e.outcome)}</Pill>
                        <Pill tone={actorTone(e.actor_kind)}>{e.actor_kind}</Pill>
                        <span className="font-mono text-[11px] text-slate-500">{e.actor_id}</span>
                        <span className="ml-auto text-[11px]"><When at={e.at} /> · #{e.seq}</span>
                      </div>
                      {(e.subject_id || Object.keys(e.details).length > 0) && (
                        <div className="mt-0.5 break-all text-[11px] text-slate-400">
                          {e.subject_id && <span className="font-mono">{e.subject_id} </span>}
                          {Object.entries(e.details).slice(0, 4).map(([k, v]) => (
                            <span key={k} className="mr-2">{k}={typeof v === "string" ? v.slice(0, 40) : JSON.stringify(v).slice(0, 60)}</span>
                          ))}
                        </div>
                      )}
                    </li>
                  ))}
                </ol>
              )}
            </div>
          )
        }
      </Guard>
    </div>
  );
};
