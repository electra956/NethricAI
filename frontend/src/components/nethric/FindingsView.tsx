import React, { useMemo, useState } from "react";
import { CheckCircle2, XCircle } from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project, User } from "../../types.ts";
import { ErrorState, Guard, KindBadge, Legend, NeedEngagement, PageHeader, Pill, errMsg, label, useLoad } from "./kit.tsx";
import type { CandidateView } from "./types.ts";

const STATE_TONE: Record<string, "ok" | "warn" | "bad" | "info" | "muted"> = {
  confirmed: "ok",
  verified: "info",
  audit_accepted: "info",
  needs_more_evidence: "warn",
  rejected: "bad",
  audit_rejected: "bad",
  dismissed: "muted",
  submitted: "muted",
};

const SEVERITIES = ["info", "low", "medium", "high", "critical"];

export const FindingsView: React.FC<{ project: Project | null; engagement: Engagement | null; user: User }> = ({
  project,
  engagement,
  user,
}) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}` : null;
  const list = useLoad<CandidateView[]>(
    () => (base ? apiFetch<CandidateView[]>(`${base}/findings`) : Promise.resolve([])),
    [base],
  );
  const [tab, setTab] = useState<"reviewed" | "candidates" | "closed">("reviewed");
  const [sel, setSel] = useState<string | null>(null);
  const [waveBusy, setWaveBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const groups = useMemo(() => {
    const d = list.data ?? [];
    return {
      reviewed: d.filter((v) => v.state === "confirmed"),
      candidates: d.filter((v) => !["confirmed", "dismissed", "rejected", "audit_rejected"].includes(v.state)),
      closed: d.filter((v) => ["dismissed", "rejected", "audit_rejected"].includes(v.state)),
    };
  }, [list.data]);

  if (!base || !project) return <NeedEngagement />;
  const shown = groups[tab];
  const current = (list.data ?? []).find((v) => v.candidate.id === sel) ?? null;

  const runWave = async () => {
    setWaveBusy(true);
    setErr(null);
    try {
      await apiFetch(`${base}/reviews/waves`, { method: "POST", body: JSON.stringify({ max_parallel: 4 }) });
      list.reload();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setWaveBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Findings"
        subtitle="Specialist agents propose candidates. A deterministic verifier checks them, an independent auditor decides, and a different human reviewer confirms. Only confirmed items are findings."
        actions={
          <button type="button" className="btn-primary !py-1.5 text-xs" disabled={waveBusy} onClick={runWave}>
            {waveBusy ? "Running review wave…" : "Run specialist review wave"}
          </button>
        }
      />
      <Legend kinds={["candidate", "reviewed", "limitation", "simulated"]} />
      {err && <ErrorState error={err} />}
      <div role="tablist" className="flex gap-1">
        {(["reviewed", "candidates", "closed"] as const).map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            type="button"
            onClick={() => setTab(t)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${tab === t ? "bg-cyan-400/15 text-cyan-200" : "text-slate-400 hover:bg-slate-800"}`}
          >
            {t === "reviewed" ? "Reviewed findings" : t === "candidates" ? "Unconfirmed candidates" : "Rejected / dismissed"} ({groups[t].length})
          </button>
        ))}
      </div>
      <Guard load={list} empty={() => shown.length === 0}
        emptyTitle={tab === "reviewed" ? "No reviewed findings yet" : "Nothing in this list"}
        emptyHint={tab === "reviewed" ? "A candidate becomes a finding only after independent audit and human review." : undefined}>
        {() => (
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
            <ul className="space-y-2">
              {shown.map((v) => (
                <li key={v.candidate.id}>
                  <button
                    type="button"
                    onClick={() => setSel(v.candidate.id)}
                    className={`card w-full p-3 text-left text-xs transition ${sel === v.candidate.id ? "!border-cyan-400/60" : "hover:border-slate-700"}`}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <KindBadge kind={v.state === "confirmed" ? "reviewed" : "candidate"} />
                      <Pill tone={STATE_TONE[v.state] ?? "muted"}>{label(v.state)}</Pill>
                      <span className="text-slate-400">{v.candidate.domain}</span>
                      <span className="ml-auto uppercase text-slate-300">
                        {v.finding ? v.finding.body.severity : `${v.candidate.severity_proposed} (proposed)`}
                      </span>
                    </div>
                    <div className="mt-1.5 font-medium text-white">{v.candidate.title}</div>
                  </button>
                </li>
              ))}
            </ul>
            {current ? (
              <Detail key={current.candidate.id} v={current} projectId={project.id} user={user} onChanged={list.reload} />
            ) : (
              <div className="card p-6 text-center text-xs text-slate-400">Select an item to see its claim, checks and decisions.</div>
            )}
          </div>
        )}
      </Guard>
    </div>
  );
};

const Detail: React.FC<{ v: CandidateView; projectId: string; user: User; onChanged: () => void }> = ({
  v,
  projectId,
  user,
  onChanged,
}) => {
  const c = v.candidate;
  const [rationale, setRationale] = useState("");
  const [severity, setSeverity] = useState(c.severity_proposed);
  const [just, setJust] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const isReviewer = user.roles.includes("reviewer") || user.roles.includes("admin");

  const post = async (path: string, body: unknown) => {
    setBusy(true);
    setErr(null);
    try {
      await apiFetch(`/api/v1/projects/${projectId}/findings/${c.id}/${path}`, { method: "POST", body: JSON.stringify(body) });
      onChanged();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <article className="card space-y-4 p-5 text-xs">
      <header className="space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <KindBadge kind={v.state === "confirmed" ? "reviewed" : "candidate"} />
          <Pill tone={STATE_TONE[v.state] ?? "muted"}>{label(v.state)}</Pill>
          <span className="text-slate-400">by {c.produced_by} · confidence {c.confidence}</span>
        </div>
        <h2 className="text-sm font-semibold text-white">{c.title}</h2>
      </header>
      <p className="text-slate-200">{c.claim}</p>
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[9rem_1fr]">
        <dt className="text-slate-500">Test cases</dt>
        <dd className="font-mono text-slate-300">{c.test_case_ids.join(", ")}</dd>
        <dt className="text-slate-500">Evidence</dt>
        <dd className="font-mono text-slate-300">{c.evidence_ids.join(", ")}</dd>
        <dt className="text-slate-500">Impact</dt>
        <dd className="text-slate-300">
          {c.impact.data_categories.join(", ") || "—"} · reachability {c.impact.reachability}
        </dd>
        <dt className="text-slate-500">Severity rationale</dt>
        <dd className="text-slate-300">{c.severity_justification}</dd>
        <dt className="text-slate-500">Uncertainty</dt>
        <dd className="text-slate-300">{c.uncertainty}</dd>
      </dl>
      <div className="space-y-1">
        {[...c.limitations, ...c.missing_evidence.map((m) => `Missing evidence: ${m}`)].map((l) => (
          <div key={l} className="flex items-start gap-2 text-slate-300">
            <KindBadge kind="limitation" /> {l}
          </div>
        ))}
      </div>

      <section aria-label="Verification checks" className="space-y-1.5">
        <h3 className="font-semibold text-white">
          Deterministic verification {v.verification ? (v.verification.passed ? "· passed" : "· failed") : "· not run"}
        </h3>
        {v.verification?.checks.map((ch) => (
          <div key={ch.name} className="flex items-start gap-2">
            {ch.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-400" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />}
            <span className="text-slate-300">
              <span className="font-mono text-slate-200">{ch.name}</span> — {ch.detail}
            </span>
          </div>
        ))}
        <p className="text-[11px] text-slate-500">{v.integrity_note}</p>
      </section>

      {v.audit && (
        <section className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
          <div className="font-semibold text-white">Independent audit: {label(v.audit.verdict)}</div>
          <div className="text-slate-300">{v.audit.rationale}</div>
          <div className="text-[11px] text-slate-500">auditor {v.audit.auditor} ({v.audit.auditor_kind})</div>
        </section>
      )}
      {v.finding && (
        <section className="rounded-lg border border-cyan-400/30 bg-cyan-400/5 p-3">
          <div className="font-semibold text-cyan-200">
            Human review: {v.finding.reviews[0]?.verdict} · severity {v.finding.body.severity}
          </div>
          <div className="text-slate-300">{v.finding.reviews[0]?.rationale}</div>
          <div className="text-[11px] text-slate-500">reviewer {v.finding.reviews[0]?.reviewer.id}</div>
        </section>
      )}

      {err && <ErrorState error={err} />}

      {v.state === "verified" && (
        <section className="space-y-2 border-t border-slate-800 pt-3">
          <h3 className="font-semibold text-white">Audit decision</h3>
          <textarea className="input h-16 text-xs" placeholder="Rationale (min 5 characters)" value={rationale} onChange={(e) => setRationale(e.target.value)} aria-label="Audit rationale" />
          <div className="flex flex-wrap gap-2">
            {["accept_for_review", "needs_more_evidence", "reject"].map((verdict) => (
              <button key={verdict} type="button" className="btn-secondary !py-1 text-xs" disabled={busy || rationale.trim().length < 5}
                onClick={() => post("audit", { verdict, rationale })}>
                {label(verdict)}
              </button>
            ))}
          </div>
        </section>
      )}

      {v.state === "audit_accepted" && (
        <section className="space-y-2 border-t border-slate-800 pt-3">
          <h3 className="font-semibold text-white">Final human review {isReviewer ? "" : "(reviewer role required)"}</h3>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="sev" className="text-slate-400">Severity</label>
            <select id="sev" className="input !w-auto" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <input className="input text-xs" placeholder="Severity justification" value={just} onChange={(e) => setJust(e.target.value)} aria-label="Severity justification" />
          <textarea className="input h-16 text-xs" placeholder="Review rationale" value={rationale} onChange={(e) => setRationale(e.target.value)} aria-label="Review rationale" />
          <div className="flex gap-2">
            <button type="button" className="btn-primary !py-1.5 text-xs" disabled={busy || !just || !rationale}
              onClick={() => post("review", { accept: true, severity, severity_justification: just, rationale })}>
              Confirm finding
            </button>
            <button type="button" className="btn-secondary !py-1.5 text-xs" disabled={busy || !just || !rationale}
              onClick={() => post("review", { accept: false, severity, severity_justification: just, rationale })}>
              Dismiss
            </button>
          </div>
          <p className="text-[11px] text-slate-500">The backend refuses reviews by the originating agent or by the auditor of this candidate.</p>
        </section>
      )}
    </article>
  );
};
