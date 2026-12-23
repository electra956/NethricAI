import React from "react";
import { apiFetch } from "../../api.ts";
import type { Engagement, PolicyStatus, Project, ReadyHealth } from "../../types.ts";
import {
  Guard,
  KindBadge,
  Legend,
  NeedEngagement,
  PageHeader,
  Pill,
  SimulatedBanner,
  Stat,
  When,
  label,
  useLoad,
} from "./kit.tsx";
import type { Overview } from "./types.ts";

const pct = (v: number | null) => (v === null ? "n/a" : `${Math.round(v * 1000) / 10}%`);

const COVERAGE_ORDER: Array<[string, string]> = [
  ["passed", "bg-cyan-400"],
  ["failed", "bg-rose-400"],
  ["inconclusive", "bg-fuchsia-400"],
  ["in_progress", "bg-violet-400"],
  ["planned", "bg-sky-400"],
  ["pending_approval", "bg-amber-400"],
  ["blocked", "bg-orange-400"],
  ["not_assessed", "bg-slate-700"],
  ["not_applicable", "bg-slate-800"],
];

export const OverviewView: React.FC<{
  project: Project | null;
  engagement: Engagement | null;
  policy: PolicyStatus | null;
  ready: ReadyHealth | null;
  readyError: string | null;
  go: (view: string) => void;
}> = ({ project, engagement, policy, ready, readyError, go }) => {
  const ov = useLoad<Overview | null>(
    () =>
      project && engagement
        ? apiFetch<Overview>(`/api/v1/projects/${project.id}/engagements/${engagement.id}/overview`)
        : Promise.resolve(null),
    [project?.id, engagement?.id],
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title="Assessment overview"
        subtitle="Live state from the backend: policy, audit chain, coverage, agent runs, approvals and reviewed results."
        actions={
          <button type="button" className="btn-secondary !py-1.5 text-xs" onClick={ov.reload}>
            Refresh
          </button>
        }
      />

      {/* Backend status: shown even without an engagement */}
      <section aria-label="Backend status" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <StatusTile label="API / database" ok={ready?.database === "ok"} value={readyError ? "unreachable" : ready?.database ?? "…"} />
        <StatusTile label="Audit chain" ok={ready?.audit_chain === "ok"} value={ready?.audit_chain ?? "…"} />
        <StatusTile label="Kill switch" ok={policy ? !policy.kill_switch : undefined} value={policy ? (policy.kill_switch ? "ENGAGED" : "off") : "…"} />
        <StatusTile label="Workers" ok={policy?.workers_enabled} value={policy ? (policy.workers_enabled ? "enabled" : "disabled") : "…"} neutral />
        <StatusTile
          label="Active validation"
          ok={policy ? !policy.active_validation_enabled : undefined}
          value={policy ? (policy.active_validation_enabled ? "on" : "off (default)") : "…"}
        />
      </section>

      {!project || !engagement ? (
        <NeedEngagement />
      ) : (
        <Guard load={ov}>
          {(o) =>
            o === null ? null : (
              <div className="space-y-5">
                {o.simulated && <SimulatedBanner />}
                <Legend />
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <Stat
                    label="Coverage"
                    accent="venom"
                    value={pct(o.coverage.coverage.value)}
                    sub={`${o.coverage.coverage.numerator}/${o.coverage.coverage.denominator} in-scope objectives conclusive`}
                  />
                  <Stat
                    label="Reviewed findings"
                    accent="venom"
                    value={Object.values(o.findings).reduce((a, b) => a + b, 0)}
                    sub={Object.entries(o.findings).map(([s, n]) => `${s}: ${n}`).join(" · ") || "none confirmed"}
                  />
                  <Stat
                    label="Candidates (unconfirmed)"
                    accent="violet"
                    value={Object.entries(o.candidates)
                      .filter(([s]) => s !== "confirmed" && s !== "dismissed")
                      .reduce((a, [, n]) => a + n, 0)}
                    sub={Object.entries(o.candidates)
                      .filter(([s]) => s !== "confirmed" && s !== "dismissed")
                      .map(([s, n]) => `${label(s)}: ${n}`).join(" · ") || "none open"}
                  />
                  <Stat
                    label="Observations · evidence"
                    value={`${o.observations.total} · ${o.evidence}`}
                    sub={Object.entries(o.observations.by_scope).map(([s, n]) => `${label(s)}: ${n}`).join(" · ")}
                  />
                </div>

                <section className="card space-y-3 p-5" aria-label="Coverage breakdown">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold text-white">Coverage of mapped objectives</h2>
                    <span className="text-[11px] text-slate-400">
                      {o.coverage.definitions.coverage} · {o.features} features
                    </span>
                  </div>
                  <div className="flex h-3 w-full overflow-hidden rounded-full bg-slate-800" role="img"
                    aria-label={`Coverage ${o.coverage.coverage.numerator} of ${o.coverage.coverage.denominator}`}>
                    {COVERAGE_ORDER.map(([s, c]) => {
                      const n = o.coverage.by_state[s] ?? 0;
                      return n ? <div key={s} className={c} style={{ width: `${(n / o.coverage.total) * 100}%` }} title={`${label(s)}: ${n}`} /> : null;
                    })}
                  </div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-300">
                    {COVERAGE_ORDER.filter(([s]) => (o.coverage.by_state[s] ?? 0) > 0).map(([s, c]) => (
                      <span key={s} className="flex items-center gap-1.5">
                        <span className={`h-2 w-2 rounded-sm ${c}`} /> {label(s)} {o.coverage.by_state[s]}
                      </span>
                    ))}
                  </div>
                  <button type="button" className="text-xs text-cyan-300 hover:underline" onClick={() => go("mapping")}>
                    Open application map & coverage →
                  </button>
                </section>

                <div className="grid gap-5 lg:grid-cols-2">
                  <section className="card space-y-3 p-5" aria-label="Agent progress">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-semibold text-white">Agent progress</h2>
                      <button type="button" className="text-xs text-cyan-300 hover:underline" onClick={() => go("agents")}>
                        Agent Control Center →
                      </button>
                    </div>
                    {o.runs.length === 0 ? (
                      <p className="text-xs text-slate-400">No orchestrator runs yet.</p>
                    ) : (
                      <ul className="space-y-2">
                        {o.runs.map((r) => (
                          <li key={r.run_id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-slate-300">{r.run_id.slice(0, 16)}…</span>
                              <Pill tone={r.status === "completed" ? "ok" : r.status === "awaiting_approval" ? "warn" : r.status === "failed" ? "bad" : "info"}>
                                {label(r.status)}
                              </Pill>
                            </div>
                            <div className="mt-1 text-slate-400">
                              iteration {r.summary.iteration} · {r.summary.tasks} tasks · {r.summary.gaps} gaps · <When at={r.created_at} />
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>

                  <section className="card space-y-3 p-5" aria-label="Browser sessions">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-semibold text-white">Approved browser sessions</h2>
                      <button type="button" className="text-xs text-cyan-300 hover:underline" onClick={() => go("browser")}>
                        Browser Workspace →
                      </button>
                    </div>
                    {o.sessions.length === 0 ? (
                      <p className="text-xs text-slate-400">
                        No sessions in this server process. Browser sessions are held in memory and end when the
                        backend restarts; their captures persist as observations and evidence.
                      </p>
                    ) : (
                      <ul className="space-y-2">
                        {o.sessions.map((s) => (
                          <li key={s.session_id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                            <span className="font-medium text-white">role: {s.role_label}</span>
                            <span className="text-slate-400">
                              {s.requests_permitted} permitted · <span className={s.requests_blocked ? "text-amber-300" : ""}>{s.requests_blocked} blocked</span>
                            </span>
                            <Pill tone={s.status === "active" ? "ok" : "muted"}>{label(s.status)}</Pill>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>
                </div>

                <section className="card flex flex-wrap items-center justify-between gap-3 p-5 text-xs">
                  <div className="space-y-1 text-slate-300">
                    <div>
                      Engagement <span className="font-medium text-white">{o.engagement.name}</span> ·{" "}
                      {label(o.engagement.environment)} · {o.engagement.status}
                    </div>
                    <div className="font-mono text-[11px] text-slate-400" title="SHA-256 verifies byte integrity only">
                      pinned scope sha256:{o.engagement.digest.slice(0, 20)}…
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <KindBadge kind="reviewed" text={`${o.reports} report(s)`} />
                    <button type="button" className="btn-primary !py-1.5 text-xs" onClick={() => go("reports")}>
                      Reports
                    </button>
                  </div>
                </section>
              </div>
            )
          }
        </Guard>
      )}
    </div>
  );
};

const StatusTile: React.FC<{ label: string; value: string; ok?: boolean; neutral?: boolean }> = ({
  label: l,
  value,
  ok,
  neutral,
}) => (
  <div className="card flex items-center justify-between gap-2 p-3">
    <div>
      <div className="text-[11px] uppercase tracking-wider text-slate-400">{l}</div>
      <div className="mt-0.5 font-mono text-sm text-white">{value}</div>
    </div>
    <span
      aria-hidden
      className={`h-2.5 w-2.5 rounded-full ${
        ok === undefined ? "bg-slate-600" : neutral ? "bg-violet-400" : ok ? "bg-cyan-400 shadow-[0_0_8px_#00e5a0]" : "bg-rose-400"
      }`}
    />
  </div>
);
