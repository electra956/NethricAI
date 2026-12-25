import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  CircleCheck,
  CirclePause,
  CircleX,
  Clapperboard,
  KeyRound,
  LoaderCircle,
  Pause,
  Play,
  Plus,
  RotateCcw,
  ShieldAlert,
  SkipForward,
  Square,
  Target,
  Workflow,
} from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Engagement, ModelConfig, PolicyStatus, Project } from "../../types.ts";
import { AgentDetail } from "../agents/AgentDetail.tsx";
import { Card, Chip, Drawer, Kpi, StatusBadge } from "../design/ui.tsx";
import { errMsg } from "../nethric/kit.tsx";
import type { Overview, RunSummary } from "../nethric/types.ts";
import { ActivityFeed } from "../workflow/ActivityFeed.tsx";
import type { DemoFinding } from "../workflow/demo.ts";
import { overallStatus } from "../workflow/model.ts";
import { useWorkflowSource } from "../workflow/useWorkflowSource.ts";
import { deriveJourney, type StepState } from "./journey.ts";
import { WorkflowMini } from "./WorkflowMini.tsx";

/** Minimal shape of GET /findings rows used here. */
interface FindingRow {
  candidate: { id: string; title: string; domain: string; feature_ids: string[]; severity_proposed: string; produced_by?: string };
  state: string;
  finding: { body: { severity: string } } | null;
}

const toDemoShape = (rows: FindingRow[]): DemoFinding[] =>
  rows.map((f) => ({
    id: f.candidate.id,
    title: f.candidate.title,
    domain: f.candidate.domain,
    state: f.state,
    severity: f.finding?.body.severity ?? f.candidate.severity_proposed,
    confirmed: Boolean(f.finding),
    feature_ids: f.candidate.feature_ids,
    test_case_ids: [],
    evidence_ids: [],
  }));

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const SEV_CLASS: Record<string, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-400",
  medium: "bg-amber-400",
  low: "bg-sky-400",
  info: "bg-slate-500",
};
const DOMAINS = [
  "authentication", "session", "authorization", "api", "client_input", "server_input",
  "file_handling", "configuration", "privacy", "business_logic", "ai_application",
] as const;
const FINAL = new Set(["completed", "partial", "blocked", "inconclusive", "cancelled", "failed"]);

export const CommandCenter: React.FC<{
  project: Project | null;
  engagement: Engagement | null;
  policy: PolicyStatus | null;
  demo: boolean;
  onDemo: (on: boolean) => void;
  go: (target: string) => void;
}> = ({ project, engagement, policy, demo, onDemo, go }) => {
  const live = !demo && project && engagement;
  const engBase = live ? `/api/v1/projects/${project.id}/engagements/${engagement.id}` : null;
  const src = useWorkflowSource(engBase ? `${engBase}/workflow` : null, demo);

  const [overview, setOverview] = useState<Overview | null>(null);
  const [findings, setFindings] = useState<DemoFinding[]>([]);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [models, setModels] = useState<ModelConfig[] | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  // Single-flight refresh: at most one reload is in flight and at most one more is queued, so
  // responses can never apply out of order and a burst of events cannot starve updates. The
  // epoch discards a reload that was started for another mode (live vs demo) or assessment.
  const epoch = useRef(0);
  const inflight = useRef(false);
  const queued = useRef(false);

  const fetchAll = useCallback(async (myEpoch: number) => {
    if (!engBase || !project) return;
    try {
      const [ov, fr, rs, ms] = await Promise.all([
        apiFetch<Overview>(`${engBase}/overview`),
        apiFetch<FindingRow[]>(`${engBase}/findings`),
        apiFetch<RunSummary[]>(`${engBase}/orchestrator/runs`),
        apiFetch<ModelConfig[]>(`/api/v1/projects/${project.id}/models`).catch(() => null),
      ]);
      if (myEpoch !== epoch.current) return;
      setOverview(ov);
      setFindings(toDemoShape(fr));
      setRuns(rs);
      setModels(ms);
      setLoadErr(null);
    } catch (e) {
      if (myEpoch === epoch.current) setLoadErr(errMsg(e));
    }
  }, [engBase, project]);

  const reloadRef = useRef<() => void>(() => {});
  reloadRef.current = () => {
    if (inflight.current) {
      queued.current = true;
      return;
    }
    inflight.current = true;
    fetchAll(epoch.current).finally(() => {
      inflight.current = false;
      if (queued.current) {
        queued.current = false;
        reloadRef.current();
      }
    });
  };
  const reload = useCallback(() => reloadRef.current(), []);

  // Demo data comes only from the recording; live data from the API.
  useEffect(() => {
    epoch.current++;
    queued.current = false;
    if (demo) {
      if (src.demo) {
        setOverview(src.demo.fixture.overview);
        setFindings(src.demo.fixture.findings);
        setRuns(src.demo.fixture.overview.runs);
        setModels(null);
      }
      return;
    }
    setOverview(null);
    setFindings([]);
    setRuns([]);
    inflight.current = false; // a reload from the previous epoch is ignored when it returns
    reload();
  }, [demo, src.demo?.fixture, fetchAll, reload]); // eslint-disable-line react-hooks/exhaustive-deps

  // Event-driven refresh: reload counts whenever these nodes record new events.
  const st = src.state;
  const refreshKey = st && !demo
    ? ["orchestrator", "governance", "recon", "mapping", "verifier", "audit_engine", "risk", "report", "dispatch"].map((id) => st.nodes[id]?.events ?? 0).join(":")
    : "";
  useEffect(() => {
    if (!refreshKey) return;
    reload();
    // A run can persist its final status just after its last event; one trailing refresh
    // after the burst settles picks that up (not a polling loop).
    const t = window.setTimeout(reload, 1200);
    return () => window.clearTimeout(t);
  }, [refreshKey, reload]);

  const journey = useMemo(() => deriveJourney(overview, st), [overview, st]);
  const latestRun = runs.length ? runs[runs.length - 1] : null;

  if (!demo && (!project || !engagement)) {
    return (
      <div className="space-y-4">
        <Header demo={demo} onDemo={onDemo} title="Command Center" sub="Select a project and an approved assessment, or open the management demo." />
        <Card>
          <div className="flex flex-wrap items-center gap-3 text-sm text-slate-300">
            <Target className="h-5 w-5 text-cyan-400" />
            <span>No approved assessment selected.</span>
            {project && (
              <button type="button" className="btn-primary !py-1.5 text-xs" onClick={() => go("new")}>
                <Plus className="h-3.5 w-3.5" /> New assessment
              </button>
            )}
            <button type="button" className="btn-secondary !py-1.5 text-xs" onClick={() => onDemo(true)}>
              <Clapperboard className="h-3.5 w-3.5" /> Open management demo
            </button>
          </div>
        </Card>
      </div>
    );
  }

  const arch = src.arch;
  const sev = SEVERITIES.map((s) => ({
    s,
    confirmed: findings.filter((f) => f.confirmed && f.severity === s).length,
    unverified: findings.filter((f) => !f.confirmed && f.state !== "dismissed" && f.severity === s).length,
  }));
  const selNode = arch?.nodes.find((n) => n.id === selected) ?? null;
  const selFindings = selNode?.domain ? findings.filter((f) => f.domain === selNode.domain) : null;
  const overall = st ? overallStatus(st) : null;
  const title = demo ? src.demo?.fixture.meta.engagement.name ?? "Management demo" : engagement?.name ?? "";

  return (
    <div className="space-y-3" data-testid="command-center">
      <Header
        demo={demo}
        onDemo={onDemo}
        title={title}
        sub={demo ? "Recorded isolated-lab run" : `${engagement?.environment === "isolated_lab" ? "Isolated lab" : "Production"} · v${engagement?.version}`}
        status={overall ? <StatusBadge status={overall.status} text={overall.text} /> : null}
        extra={!demo && project ? (
          <button type="button" className="btn-secondary !py-1.5 text-xs" onClick={() => go("new")}>
            <Plus className="h-3.5 w-3.5" /> New assessment
          </button>
        ) : null}
      />
      {demo && <DemoBar src={src} />}
      {(src.error || loadErr) && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200" role="alert">{src.error ?? loadErr}</div>
      )}
      {policy?.kill_switch && !demo && (
        <div className="rounded-lg border border-rose-500/50 bg-rose-500/15 px-3 py-2 text-xs font-semibold text-rose-100" role="alert">
          Kill switch engaged: all execution is stopped.
        </div>
      )}

      <JourneyStrip steps={journey} />

      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_25rem]">
        <div className="min-w-0 space-y-3">
          <Card
            title={<span className="flex items-center gap-1.5"><Workflow className="h-3.5 w-3.5" /> Agent workflow</span>}
            actions={
              <span className="flex items-center gap-2">
                {!demo && <Chip tone={src.stream.status === "live" ? "green" : src.stream.status === "offline" ? "red" : "amber"} title={src.stream.detail}>stream {src.stream.status}</Chip>}
                <button type="button" className="text-[11px] text-cyan-300 hover:underline" onClick={() => go("agents:workflow")}>Open full view</button>
              </span>
            }
          >
            {arch && st ? (
              <WorkflowMini arch={arch} state={st} selected={selected} onSelect={setSelected} />
            ) : (
              <div className="flex h-[28rem] items-center justify-center text-xs text-slate-400" role="status">Loading workflow…</div>
            )}
            <p className="mt-1.5 text-[10px] text-slate-500">
              Edges animate only when a recorded event moves work between nodes. Agents run fixed rules; specialists an administrator assigns a model to also propose model-assisted candidates, which the verifier re-checks.
            </p>
          </Card>

          {!demo && project && engagement && (
            <RunControl
              project={project}
              engagement={engagement}
              latest={latestRun}
              disabled={Boolean(policy?.kill_switch)}
              onChanged={reload}
              go={go}
            />
          )}

          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Kpi label="Observations" value={overview?.observations.total ?? "—"} hint="Recon observations recorded for this assessment" />
            <Kpi label="Features" value={overview?.features ?? "—"} hint="Application features mapped" />
            <Kpi label="Coverage" value={overview?.coverage.coverage.value != null ? `${Math.round(overview.coverage.coverage.value * 1000) / 10}%` : "—"}
              hint={overview ? `${overview.coverage.coverage.numerator}/${overview.coverage.coverage.denominator}: ${overview.coverage.definitions.coverage}` : undefined} />
            <Kpi label="Candidates" value={overview ? Object.values(overview.candidates).reduce((a, b) => a + b, 0) : "—"} hint="Unconfirmed until audit and human review" />
            <Kpi label="Confirmed" value={overview ? Object.values(overview.findings).reduce((a, b) => a + b, 0) : "—"} tone="green" hint="Accepted by independent human review" />
            <Kpi label="Evidence" value={overview?.evidence ?? "—"} hint="Evidence items with provenance" />
          </div>

          <div className="grid gap-3 lg:grid-cols-3">
            <Card title="Findings by severity">
              <SeverityBars rows={sev} />
              <button type="button" className="mt-2 text-[11px] text-cyan-300 hover:underline" onClick={() => go("findings")}>Review findings</button>
            </Card>
            <Card title="Approved scope">
              {demo ? (
                <p className="text-[12px] text-slate-300">
                  Isolated lab · simulated target. Scope digest <span className="font-mono">{overview?.engagement.digest.slice(0, 12)}…</span>
                </p>
              ) : engagement ? <ScopeSummary e={engagement} /> : null}
            </Card>
            <Card title="Models">
              <ModelSummary models={models} demo={demo} go={go} />
            </Card>
          </div>
        </div>

        <Card title="Live activity" className="flex min-h-[28rem] flex-col xl:max-h-[calc(100vh-10rem)]">
          {arch && st ? (
            <ActivityFeed arch={arch} events={st.feed} onSelectAgent={setSelected} className="min-h-0 flex-1" />
          ) : (
            <p className="text-xs text-slate-400">Waiting for workflow events…</p>
          )}
        </Card>
      </div>

      <Drawer open={Boolean(selNode)} title="Agent details" onClose={() => setSelected(null)}>
        {selNode && st && (
          <AgentDetail
            node={selNode}
            rt={st.nodes[selNode.id]}
            feed={st.feed}
            features={selFindings ? Array.from(new Set(selFindings.flatMap((f) => f.feature_ids))) : undefined}
            results={selFindings ? selFindings.map((f) => `${f.title} (${f.state.replace(/_/g, " ")})`) : undefined}
          />
        )}
      </Drawer>
    </div>
  );
};

/* ------------------------------------------------------------------ parts */

const Header: React.FC<{
  demo: boolean;
  onDemo: (on: boolean) => void;
  title: string;
  sub: string;
  status?: React.ReactNode;
  extra?: React.ReactNode;
}> = ({ demo, onDemo, title, sub, status, extra }) => (
  <div className="flex flex-wrap items-center gap-3">
    <div className="min-w-0">
      <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-slate-500">Command Center</div>
      <h1 className="truncate text-lg font-semibold text-white">{title}</h1>
      <div className="text-[12px] text-slate-400">{sub}</div>
    </div>
    {status}
    <div className="ml-auto flex items-center gap-2">
      {extra}
      <button
        type="button"
        onClick={() => onDemo(!demo)}
        aria-pressed={demo}
        className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium ${
          demo ? "border-violet-400/60 bg-violet-500/20 text-violet-100" : "border-slate-700 text-slate-200 hover:bg-slate-800"
        }`}
      >
        <Clapperboard className="h-3.5 w-3.5" /> {demo ? "Exit demo" : "Management demo"}
      </button>
    </div>
  </div>
);

const DemoBar: React.FC<{ src: ReturnType<typeof useWorkflowSource> }> = ({ src }) => {
  const d = src.demo;
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-violet-400/50 bg-violet-500/15 px-3 py-2 text-xs text-violet-100" data-testid="demo-banner" role="status">
      <Clapperboard className="h-4 w-4" />
      <strong className="tracking-wide">SIMULATED DEMO</strong>
      <span className="text-violet-200/90">
        Replay of a recorded run against the bundled simulated lab target. Nothing here is live, and no control acts on the backend.
      </span>
      {d && (
        <span className="ml-auto flex items-center gap-1.5">
          <button type="button" className="rounded border border-violet-400/40 px-1.5 py-0.5 hover:bg-violet-500/20" onClick={d.toggle} aria-label={d.playing ? "Pause replay" : "Play replay"}>
            {d.playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
          </button>
          <button type="button" className="rounded border border-violet-400/40 px-1.5 py-0.5 hover:bg-violet-500/20" onClick={d.restart} aria-label="Restart replay">
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
          <button type="button" className="rounded border border-violet-400/40 px-1.5 py-0.5 hover:bg-violet-500/20" onClick={d.skipToEnd} aria-label="Skip to end of replay">
            <SkipForward className="h-3.5 w-3.5" />
          </button>
          <select className="rounded border border-violet-400/40 bg-slate-950 px-1 py-0.5" value={d.speed} onChange={(e) => d.setSpeed(Number(e.target.value))} aria-label="Replay speed">
            {[0.5, 1, 2, 4].map((s) => <option key={s} value={s}>{s}×</option>)}
          </select>
          <span className="font-mono">{d.done}/{d.total}</span>
        </span>
      )}
      {d && (
        <span className="w-full text-[10px] text-violet-200/70">
          Recorded {new Date(d.fixture.meta.recorded_at).toLocaleString()} · backend {d.fixture.meta.backend_commit} · {d.fixture.meta.note}
        </span>
      )}
    </div>
  );
};

const STEP_STYLE: Record<StepState, { cls: string; icon: React.ReactNode; text: string }> = {
  done: { cls: "border-emerald-400/50 text-emerald-200", icon: <CircleCheck className="h-3.5 w-3.5 text-emerald-300" />, text: "Done" },
  active: { cls: "border-violet-400/70 text-violet-100", icon: <LoaderCircle className="h-3.5 w-3.5 animate-spin text-violet-300" />, text: "Running" },
  waiting: { cls: "border-amber-400/60 text-amber-100", icon: <CirclePause className="h-3.5 w-3.5 text-amber-300" />, text: "Waiting" },
  blocked: { cls: "border-rose-500/60 text-rose-100", icon: <CircleX className="h-3.5 w-3.5 text-rose-300" />, text: "Blocked" },
  not_started: { cls: "border-slate-800 text-slate-400", icon: <span className="h-3.5 w-3.5 rounded-full border border-slate-600" />, text: "Not started" },
};

const JourneyStrip: React.FC<{ steps: ReturnType<typeof deriveJourney> }> = ({ steps }) => (
  <ol className="grid gap-1.5 sm:grid-cols-3 lg:grid-cols-9" aria-label="Assessment journey" data-testid="journey">
    {steps.map((s, i) => {
      const st = STEP_STYLE[s.state];
      return (
        <li key={s.id} className={`rounded-lg border bg-slate-900/70 px-2.5 py-2 ${st.cls}`} data-state={s.state}>
          <div className="flex items-center gap-1.5 text-[11px] font-semibold">
            {st.icon}
            <span className="text-slate-500">{i + 1}</span>
            <span className="truncate">{s.label}</span>
          </div>
          <div className="mt-0.5 truncate text-[10.5px] text-slate-400" title={s.detail}>
            <span className="sr-only">{st.text}: </span>{s.detail}
          </div>
        </li>
      );
    })}
  </ol>
);

const SeverityBars: React.FC<{ rows: Array<{ s: string; confirmed: number; unverified: number }> }> = ({ rows }) => {
  const max = Math.max(1, ...rows.map((r) => r.confirmed + r.unverified));
  return (
    <div className="space-y-1.5" data-testid="severity-bars">
      {rows.map((r) => (
        <div key={r.s} className="grid grid-cols-[4rem_minmax(0,1fr)_3.5rem] items-center gap-2 text-[11px]">
          <span className="capitalize text-slate-300">{r.s}</span>
          <span className="flex h-2 overflow-hidden rounded bg-slate-800">
            <span className={SEV_CLASS[r.s]} style={{ width: `${(r.confirmed / max) * 100}%` }} />
            <span className={`${SEV_CLASS[r.s]} opacity-35`} style={{ width: `${(r.unverified / max) * 100}%` }} />
          </span>
          <span className="text-right tabular-nums text-slate-400" title="confirmed / unverified">{r.confirmed} / {r.unverified}</span>
        </div>
      ))}
      <p className="text-[10px] text-slate-500">Solid: confirmed by human review. Faded: unverified candidates (proposed severity).</p>
    </div>
  );
};

const ScopeSummary: React.FC<{ e: Engagement }> = ({ e }) => {
  const fmt = (r: { scheme: string; host: string; port: number | null; path_prefix: string }) =>
    `${r.scheme}://${r.host}${r.port ? `:${r.port}` : ""}${r.path_prefix || ""}`;
  return (
    <div className="space-y-1.5 text-[12px] text-slate-300">
      <div className="truncate font-mono text-[11px] text-cyan-200" title={e.target_url}>{e.target_url}</div>
      <div>{e.scope.include.length} included · {e.scope.exclude.length} excluded{e.scope.lab_hosts.length ? ` · ${e.scope.lab_hosts.length} lab hosts` : ""}</div>
      <ul className="font-mono text-[10.5px] text-slate-400">
        {e.scope.include.slice(0, 3).map((r) => <li key={fmt(r)} className="truncate">+ {fmt(r)}</li>)}
        {e.scope.exclude.slice(0, 2).map((r) => <li key={fmt(r)} className="truncate">− {fmt(r)}</li>)}
      </ul>
      <div className="truncate text-slate-400" title={e.authorization_reference}>Authorization: {e.authorization_reference}</div>
      <div className="text-slate-400">Categories: {e.task_categories.join(", ") || "—"}</div>
      <div className="font-mono text-[10px] text-slate-500" title="SHA-256 checks byte integrity only, not correctness">digest {e.pinned_digest.slice(0, 16)}…</div>
    </div>
  );
};

const ModelSummary: React.FC<{ models: ModelConfig[] | null; demo: boolean; go: (t: string) => void }> = ({ models, demo, go }) => (
  <div className="space-y-1.5 text-[12px]">
    {demo ? (
      <p className="text-slate-400">Model settings are not part of the recording.</p>
    ) : models === null ? (
      <p className="text-slate-400">Not available for your role.</p>
    ) : models.length === 0 ? (
      <p className="text-slate-400">No provider configured.</p>
    ) : (
      <ul className="space-y-1">
        {models.slice(0, 4).map((m) => (
          <li key={m.id} className="flex items-center justify-between gap-2">
            <span className="truncate text-slate-200" title={`${m.provider} · ${m.model_name}`}>{m.display_name}</span>
            <Chip tone={m.last_test_status === "ok" ? "green" : m.last_test_status ? "red" : "gray"}>{m.last_test_status ?? "untested"}</Chip>
          </li>
        ))}
      </ul>
    )}
    <p className="text-[10px] text-slate-500">Models are used only by specialists assigned to them (Agents → Registry); model claims are re-checked by the verifier.</p>
    {!demo && <button type="button" className="text-[11px] text-cyan-300 hover:underline" onClick={() => go("admin:models")}>Model settings</button>}
  </div>
);

/* ------------------------------------------------------------- run control */

const RunControl: React.FC<{
  project: Project;
  engagement: Engagement;
  latest: RunSummary | null;
  disabled: boolean;
  onChanged: () => void;
  go: (t: string) => void;
}> = ({ project, engagement, latest, disabled, onChanged, go }) => {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [openStart, setOpenStart] = useState(false);
  const [content, setContent] = useState("");
  const [fmt, setFmt] = useState<"records_json" | "lines">("lines");
  const [domains, setDomains] = useState<string[]>([...DOMAINS]);
  const runBase = `/api/v1/projects/${project.id}/orchestrator/runs`;
  const engBase = `/api/v1/projects/${project.id}/engagements/${engagement.id}`;
  const status = latest?.status ?? null;

  const call = async (path: string, body: unknown, ok: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await apiFetch(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
      setMsg({ ok: true, text: ok });
      onChanged();
      return true;
    } catch (e) {
      setMsg({ ok: false, text: errMsg(e) });
      return false;
    } finally {
      setBusy(false);
    }
  };

  const start = async () => {
    const done = await call(
      `${engBase}/orchestrator/runs`,
      {
        sources: [{
          id: "s-command-center",
          origin: engagement.environment === "isolated_lab" ? "lab_fixture" : "inventory_export",
          source_label: "command_center",
          format: fmt,
          content,
        }],
      },
      "Run started. The orchestrator proposes; the policy service decides every action.",
    );
    if (done) setOpenStart(false);
  };

  const canPause = status === "running";
  const canResume = status === "paused" || status === "awaiting_approval";
  const canCancel = status !== null && !FINAL.has(status);

  return (
    <Card title="Run control" actions={latest ? <span className="font-mono text-[10px] text-slate-500">{latest.run_id.slice(0, 16)}… · {latest.status.replace(/_/g, " ")}</span> : null}>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="btn-primary !py-1.5 text-xs" disabled={busy || disabled} onClick={() => setOpenStart((o) => !o)}>
          <Play className="h-3.5 w-3.5" /> Start orchestrator run
        </button>
        <button type="button" className="btn-secondary !py-1.5 text-xs" disabled={busy || disabled || !canPause}
          title={canPause ? "Pause at the next node boundary" : "Available while the latest run is running"}
          onClick={() => latest && call(`${runBase}/${latest.run_id}/pause`, undefined, "Pause requested")}>
          <Pause className="h-3.5 w-3.5" /> Pause
        </button>
        <button type="button" className="btn-secondary !py-1.5 text-xs" disabled={busy || disabled || !canResume}
          title="Resume (human only); approvals are still enforced"
          onClick={() => latest && call(`${runBase}/${latest.run_id}/resume`, undefined, "Resumed")}>
          <Play className="h-3.5 w-3.5" /> Resume
        </button>
        <button type="button" className="btn-secondary !py-1.5 text-xs !text-rose-200" disabled={busy || !canCancel}
          onClick={() => latest && call(`${runBase}/${latest.run_id}/cancel`, undefined, "Run cancelled")}>
          <Square className="h-3.5 w-3.5" /> Stop
        </button>
        {status === "awaiting_approval" && (
          <button type="button" className="inline-flex items-center gap-1 rounded-lg border border-amber-400/50 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-100"
            onClick={() => go("agents:workflow")}>
            <ShieldAlert className="h-3.5 w-3.5" /> Approval needed: review in Live Workflow
          </button>
        )}
        <button type="button" className="ml-auto inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:underline" onClick={() => go("recon:browser")}>
          <KeyRound className="h-3.5 w-3.5" /> Authentication (browser credentials)
        </button>
      </div>

      {openStart && (
        <div className="mt-3 space-y-2 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
          <label className="block text-[11px] font-medium text-slate-300" htmlFor="cc-src">Approved inventory source</label>
          <textarea id="cc-src" className="input h-20 font-mono text-[11px]" value={content} onChange={(e) => setContent(e.target.value)}
            placeholder={fmt === "lines" ? "One in-scope URL per line, e.g.\nhttps://app.example.com/login" : '{"records": [...]}'} />
          <div className="flex flex-wrap items-center gap-2">
            <select className="input !w-auto !py-1 text-xs" value={fmt} onChange={(e) => setFmt(e.target.value as "lines" | "records_json")} aria-label="Source format">
              <option value="lines">lines</option>
              <option value="records_json">records_json</option>
            </select>
            <button type="button" className="btn-primary !py-1.5 text-xs" disabled={busy || !content.trim()} onClick={start}>Start run</button>
            <span className="text-[10px] text-slate-500">Imported as untrusted data; out-of-scope entries are rejected by policy.</span>
          </div>
        </div>
      )}

      <div className="mt-3 border-t border-slate-800 pt-3">
        <div className="mb-1.5 flex items-center justify-between">
          <span className="text-[11px] font-medium text-slate-300">Methodology: specialist review domains</span>
          <span className="flex gap-2 text-[10px]">
            <button type="button" className="text-slate-400 hover:text-white" onClick={() => setDomains([...DOMAINS])}>All</button>
            <button type="button" className="text-slate-400 hover:text-white" onClick={() => setDomains([])}>None</button>
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {DOMAINS.map((d) => (
            <label key={d} className={`flex cursor-pointer items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] ${domains.includes(d) ? "border-cyan-400/50 text-cyan-100" : "border-slate-700 text-slate-400"}`}>
              <input type="checkbox" className="sr-only" checked={domains.includes(d)}
                onChange={(e) => setDomains(e.target.checked ? [...domains, d] : domains.filter((x) => x !== d))} />
              {d.replace(/_/g, " ")}
            </label>
          ))}
        </div>
        <button type="button" className="btn-secondary mt-2 !py-1.5 text-xs" disabled={busy || disabled || domains.length === 0}
          onClick={() => call(`${engBase}/reviews/waves`,
            // Model-assisted agents (Phase 11.1) need more time than rule-based ones.
            { domains, max_parallel: 4, task_timeout_s: 120, max_seconds: 600 },
            "Review wave finished. Candidates need independent audit and human review.")}>
          <Play className="h-3.5 w-3.5" /> Run specialist review ({domains.length})
        </button>
      </div>

      {msg && (
        <p className={`mt-2 text-[11px] ${msg.ok ? "text-emerald-300" : "text-rose-300"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</p>
      )}
    </Card>
  );
};
