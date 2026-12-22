import React, { useEffect, useState } from "react";
import { Activity, CheckCircle2, RefreshCw, ShieldAlert } from "lucide-react";
import { apiFetch } from "../api.ts";
import type { AuditResponse, Project, TaskEventItem, TaskItem } from "../types.ts";

interface Props {
  project: Project;
  events: TaskEventItem[];
  tasks: TaskItem[];
  onRefresh: () => void;
}

export const EventsAuditView: React.FC<Props> = ({ project, events, tasks, onRefresh }) => {
  const [audit, setAudit] = useState<AuditResponse | null>(null);

  const loadAudit = async () => {
    const res = await apiFetch<AuditResponse>(`/api/v1/projects/${project.id}/audit`);
    setAudit(res);
  };

  useEffect(() => {
    loadAudit().catch(() => {});
  }, [project.id, events.length]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">Task Events &amp; Audit Chain</h2>
          <p className="text-sm text-slate-400">
            Backend-driven status events paired with a tamper-evident, hash-chained audit log.
          </p>
        </div>
        <button
          type="button"
          className="btn-secondary"
          onClick={() => {
            onRefresh();
            loadAudit().catch(() => {});
          }}
        >
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <div className="card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Activity className="h-4 w-4 text-cyan-400" /> Backend Events ({events.length})
            </h3>
            <span className="text-[11px] text-slate-500">{tasks.length} tasks</span>
          </div>
          {events.length === 0 ? (
            <p className="text-xs text-slate-500">No events recorded for this project yet.</p>
          ) : (
            <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
              {[...events].reverse().map((ev) => (
                <div
                  key={ev.event_id}
                  className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-cyan-300">{ev.event_type}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                      {ev.status}
                    </span>
                  </div>
                  <p className="text-slate-200">{ev.message}</p>
                  <p className="text-[10px] text-slate-500">
                    seq #{ev.seq} · {new Date(ev.created_at).toLocaleString()}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Hash-Chained Audit Log</h3>
            {audit && (
              <span
                className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                  audit.chain_verified
                    ? "bg-emerald-500/15 text-emerald-300"
                    : "bg-rose-500/15 text-rose-300"
                }`}
              >
                {audit.chain_verified ? (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5" /> Chain Verified
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5" /> Integrity Issue
                  </>
                )}
              </span>
            )}
          </div>
          {audit && <p className="text-[11px] text-slate-500">{audit.integrity_note}</p>}
          <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
            {audit?.events.map((ev) => (
              <div
                key={ev.event_id}
                className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-white">{ev.action}</span>
                  <span className="text-[10px] text-slate-400">{ev.outcome}</span>
                </div>
                <p className="font-mono text-[10px] text-slate-500">
                  #{ev.seq} · hash {ev.hash.slice(0, 16)}… · actor {ev.actor_id.slice(0, 14)}
                </p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
