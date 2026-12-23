import React, { useState } from "react";
import { Bot, Check, Pause, Play, X } from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project } from "../../types.ts";
import { Empty, ErrorState, Guard, KindBadge, NeedEngagement, PageHeader, Pill, When, errMsg, label, useLoad } from "./kit.tsx";
import type { RunDetail, RunSummary } from "./types.ts";

const tone = (s: string) =>
  s === "completed" || s === "done" ? "ok" : s === "awaiting_approval" ? "warn" : s === "failed" || s === "cancelled" ? "bad" : "info";

export const AgentControlView: React.FC<{ project: Project | null; engagement: Engagement | null }> = ({
  project,
  engagement,
}) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}` : null;
  const runs = useLoad<RunSummary[]>(
    () => (base && engagement ? apiFetch<RunSummary[]>(`${base}/engagements/${engagement.id}/orchestrator/runs`) : Promise.resolve([])),
    [base, engagement?.id],
  );
  const [sel, setSel] = useState<string | null>(null);
  const runId = sel ?? runs.data?.[runs.data.length - 1]?.run_id ?? null;
  const run = useLoad<RunDetail | null>(
    () => (base && runId ? apiFetch<RunDetail>(`${base}/orchestrator/runs/${runId}`) : Promise.resolve(null)),
    [base, runId],
  );
  const [src, setSrc] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!base || !engagement) return <NeedEngagement />;

  const call = async (path: string, body?: unknown) => {
    setBusy(true);
    setErr(null);
    try {
      const r = await apiFetch<RunDetail>(`${base}${path}`, { method: "POST", body: body ? JSON.stringify(body) : undefined });
      if (r && r.run_id) setSel(r.run_id);
      runs.reload();
      run.reload();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const start = () =>
    call(`/engagements/${engagement.id}/orchestrator/runs`, {
      sources: [{ id: "s-dashboard", origin: engagement.environment === "isolated_lab" ? "lab_fixture" : "inventory_export",
        source_label: "dashboard_source", format: "records_json", content: src }],
    });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Agent Control Center"
        subtitle="The orchestrator plans from structured context and adapts to observations, but it only proposes. Every follow-up is decided by the policy service and approved by a human here."
      />
      {err && <ErrorState error={err} />}
      <div className="grid gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <aside className="space-y-3">
          <div className="card space-y-2 p-4">
            <h2 className="text-xs font-semibold text-white">Start a run</h2>
            <textarea className="input h-20 font-mono text-[11px]" placeholder='{"records": [...]} approved export' value={src}
              onChange={(e) => setSrc(e.target.value)} aria-label="Approved source" />
            <button type="button" className="btn-primary w-full !py-1.5 text-xs" disabled={busy || !src.trim()} onClick={start}>
              <Play className="h-3.5 w-3.5" /> Start orchestrator
            </button>
          </div>
          <Guard load={runs} empty={(d) => d.length === 0} emptyTitle="No runs yet">
            {(list) => (
              <ul className="space-y-1.5">
                {[...list].reverse().map((r) => (
                  <li key={r.run_id}>
                    <button type="button" onClick={() => setSel(r.run_id)}
                      className={`card w-full p-3 text-left text-xs ${runId === r.run_id ? "!border-cyan-400/60" : ""}`}>
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-slate-300">{r.run_id.slice(0, 14)}…</span>
                        <Pill tone={tone(r.status)}>{label(r.status)}</Pill>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400"><When at={r.created_at} /></div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Guard>
        </aside>

        <Guard load={run}>
          {(d) =>
            !d ? (
              <Empty title="Select a run" />
            ) : (
              <div className="space-y-4 text-xs">
                <section className="card space-y-2 p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Bot className="h-4 w-4 text-violet-300" />
                    <span className="font-mono text-slate-200">{d.run_id}</span>
                    <Pill tone={tone(d.status)}>{label(d.status)}</Pill>
                    <span className="text-slate-400">iteration {d.iteration} · {d.steps} steps</span>
                    <span className="ml-auto flex gap-2">
                      {d.status === "awaiting_approval" && (
                        <button type="button" className="btn-secondary !py-1 text-xs" disabled={busy} onClick={() => call(`/orchestrator/runs/${d.run_id}/resume`)}>
                          <Play className="h-3.5 w-3.5" /> Resume
                        </button>
                      )}
                      {!["completed", "partial", "failed", "cancelled"].includes(d.status) && (
                        <button type="button" className="btn-secondary !py-1 text-xs" disabled={busy} onClick={() => call(`/orchestrator/runs/${d.run_id}/cancel`)}>
                          <Pause className="h-3.5 w-3.5" /> Cancel
                        </button>
                      )}
                    </span>
                  </div>
                  {d.status_reason && <p className="text-slate-400">{d.status_reason}</p>}
                  <TaskBar tasks={d.tasks} />
                </section>

                <section className="card space-y-2 p-4">
                  <h2 className="font-semibold text-white">Approvals ({d.follow_ups.length} follow-ups)</h2>
                  {d.follow_ups.length === 0 && <p className="text-slate-400">No follow-ups proposed.</p>}
                  {d.follow_ups.map((f) => {
                    const waiting = d.awaiting_approval.includes(f.request_id);
                    return (
                      <div key={f.request_id} className={`flex flex-wrap items-center gap-2 rounded-lg border p-2.5 ${waiting ? "border-amber-400/40 bg-amber-400/5" : "border-slate-800"}`}>
                        <Pill tone={waiting ? "warn" : f.status.includes("reject") || f.status.includes("den") ? "bad" : "ok"}>{label(waiting ? "awaiting approval" : f.status)}</Pill>
                        <span className="break-all font-mono text-slate-200">{f.target}</span>
                        {f.reasons.length > 0 && <span className="text-rose-300">{f.reasons.join(", ")}</span>}
                        {waiting && (
                          <span className="ml-auto flex gap-2">
                            <button type="button" className="btn-secondary !py-1 text-xs" disabled={busy}
                              onClick={() => call(`/orchestrator/runs/${d.run_id}/approve`, { request_id: f.request_id })}>
                              <Check className="h-3.5 w-3.5" /> Approve
                            </button>
                            <button type="button" className="btn-secondary !py-1 text-xs" disabled={busy}
                              onClick={() => call(`/orchestrator/runs/${d.run_id}/reject`, { request_id: f.request_id, reason: "Rejected in dashboard" })}>
                              <X className="h-3.5 w-3.5" /> Reject
                            </button>
                          </span>
                        )}
                      </div>
                    );
                  })}
                </section>

                <section className="card space-y-2 p-4">
                  <h2 className="font-semibold text-white">Adaptations (feedback from observations)</h2>
                  {d.adaptations.map((a, i) => (
                    <div key={i} className="rounded-lg border border-slate-800 p-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <Pill tone="info">{label(a.kind)}</Pill>
                        <span className="text-slate-200">{a.change}</span>
                      </div>
                      <div className="mt-0.5 text-slate-400">why: {a.reason} · iteration {a.iteration} · based on {a.evidence.length} untrusted record(s)</div>
                    </div>
                  ))}
                  {d.gaps.length > 0 && (
                    <div className="space-y-1 pt-1">
                      {d.gaps.map((g, i) => (
                        <div key={i} className="flex items-start gap-2 text-slate-300"><KindBadge kind="limitation" text="Gap" /> {label(g.kind)}: {g.detail}</div>
                      ))}
                    </div>
                  )}
                </section>

                <section className="card space-y-2 p-4">
                  <h2 className="font-semibold text-white">
                    Knowledge-guided plan · {d.recommendations.filter((r) => r.references.length).length}/{d.recommendations.length} recommendations cite reviewed sources
                  </h2>
                  <ul className="max-h-96 space-y-1.5 overflow-y-auto">
                    {d.recommendations.slice(0, 60).map((r, i) => (
                      <li key={i} className="rounded-lg border border-slate-800 p-2.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-cyan-300">{r.test_case_id}</span>
                          <span className="text-slate-200">{r.title}</span>
                          <span className="text-slate-400">on {r.feature}</span>
                          {r.references.length > 0 ? <Pill tone="info">{r.references.length} citation(s)</Pill> : <Pill>no citation</Pill>}
                          {r.approval_requirement !== "none" && <Pill tone="warn">{label(r.approval_requirement)}</Pill>}
                        </div>
                        <div className="mt-0.5 text-slate-400">{r.rationale}</div>
                      </li>
                    ))}
                  </ul>
                </section>
              </div>
            )
          }
        </Guard>
      </div>
    </div>
  );
};

const TaskBar: React.FC<{ tasks: RunDetail["tasks"] }> = ({ tasks }) => {
  const counts = tasks.reduce<Record<string, number>>((m, t) => ({ ...m, [t.state]: (m[t.state] ?? 0) + 1 }), {});
  return (
    <div className="space-y-1">
      <div className="flex h-2 overflow-hidden rounded-full bg-slate-800">
        {tasks.map((t) => (
          <div key={t.id} title={`${t.id} ${t.kind}: ${t.state}${t.reason ? ` (${t.reason})` : ""}`}
            className={`h-full flex-1 border-r border-slate-950 ${t.state === "done" ? "bg-cyan-400" : t.state === "failed" || t.state === "denied" ? "bg-rose-400" : t.state === "skipped" ? "bg-slate-600" : "bg-violet-400"}`} />
        ))}
      </div>
      <div className="text-[11px] text-slate-400">{Object.entries(counts).map(([k, v]) => `${label(k)} ${v}`).join(" · ")}</div>
    </div>
  );
};
