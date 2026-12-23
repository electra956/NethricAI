import React, { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";
import { ApiError } from "../../api.ts";

export const errMsg = (e: unknown, fallback = "Request failed"): string =>
  e instanceof ApiError ? `${e.message} (HTTP ${e.status})` : e instanceof Error ? e.message : fallback;

/** Load data from the backend with explicit loading / error state and a reload handle. */
export function useLoad<T>(fn: () => Promise<T>, deps: React.DependencyList) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(fn, deps);
  const reload = useCallback(async () => {
    const my = ++seq.current;
    setLoading(true);
    try {
      const d = await run();
      if (my === seq.current) {
        setData(d);
        setError(null);
      }
    } catch (e) {
      if (my === seq.current) setError(errMsg(e));
    } finally {
      if (my === seq.current) setLoading(false);
    }
  }, [run]);
  useEffect(() => {
    reload();
  }, [reload]);
  return { data, error, loading, reload, setData };
}

/* ---------------------------------------------------------------- record kinds */

export type RecordKind =
  | "observation"
  | "candidate"
  | "reviewed"
  | "limitation"
  | "simulated"
  | "untrusted";

const KIND: Record<RecordKind, { label: string; cls: string; help: string }> = {
  observation: {
    label: "Observation",
    cls: "border-sky-400/40 bg-sky-400/10 text-sky-200",
    help: "Raw, untrusted data recorded by an approved capability. Not a finding.",
  },
  candidate: {
    label: "Candidate",
    cls: "border-amber-400/50 bg-amber-400/10 text-amber-200",
    help: "Proposed by a specialist agent. Unconfirmed until independent audit and human review.",
  },
  reviewed: {
    label: "Reviewed finding",
    cls: "border-cyan-400/60 bg-cyan-400/15 text-cyan-200",
    help: "Confirmed by an independent human reviewer against its current content digest.",
  },
  limitation: {
    label: "Limitation",
    cls: "border-slate-500/60 bg-slate-800 text-slate-300",
    help: "What a record does not establish. Always read alongside the claim.",
  },
  simulated: {
    label: "Simulated",
    cls: "border-violet-400/60 bg-violet-500/15 text-violet-200",
    help: "Produced against the isolated lab fixture, not a real system.",
  },
  untrusted: {
    label: "Untrusted",
    cls: "border-orange-400/40 bg-orange-400/10 text-orange-200",
    help: "Target-derived or uploaded content. Data only, never authority.",
  },
};

export const KindBadge: React.FC<{ kind: RecordKind; text?: string }> = ({ kind, text }) => (
  <span
    title={KIND[kind].help}
    className={`inline-flex items-center whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${KIND[kind].cls}`}
  >
    {text ?? KIND[kind].label}
  </span>
);

export const Legend: React.FC<{ kinds?: RecordKind[] }> = ({
  kinds = ["observation", "candidate", "reviewed", "limitation", "simulated"],
}) => (
  <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-[11px] text-slate-400">
    <span className="font-medium text-slate-300">Legend</span>
    {kinds.map((k) => (
      <span key={k} className="flex items-center gap-1.5">
        <KindBadge kind={k} />
        <span className="hidden lg:inline">{KIND[k].help}</span>
      </span>
    ))}
  </div>
);

/* ---------------------------------------------------------------- states */

export const Loading: React.FC<{ what?: string }> = ({ what = "Loading" }) => (
  <div role="status" className="flex items-center gap-2 p-6 text-sm text-slate-400">
    <Loader2 className="h-4 w-4 animate-spin text-cyan-400" /> {what}…
  </div>
);

export const ErrorState: React.FC<{ error: string; onRetry?: () => void }> = ({
  error,
  onRetry,
}) => (
  <div
    role="alert"
    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-100"
  >
    <span className="flex items-center gap-2">
      <AlertTriangle className="h-4 w-4 shrink-0 text-rose-300" /> {error}
    </span>
    {onRetry && (
      <button type="button" className="btn-secondary !py-1 text-xs" onClick={onRetry}>
        <RefreshCw className="h-3.5 w-3.5" /> Retry
      </button>
    )}
  </div>
);

export const Empty: React.FC<{ title: string; hint?: React.ReactNode }> = ({ title, hint }) => (
  <div className="card flex flex-col items-center gap-2 p-8 text-center">
    <Inbox className="h-7 w-7 text-slate-600" />
    <p className="text-sm font-medium text-slate-200">{title}</p>
    {hint && <p className="max-w-lg text-xs text-slate-400">{hint}</p>}
  </div>
);

/** Render loading / error / empty states before the content. */
export function Guard<T>({
  load,
  empty,
  emptyTitle,
  emptyHint,
  children,
}: {
  load: { data: T | null; error: string | null; loading: boolean; reload: () => void };
  empty?: (d: T) => boolean;
  emptyTitle?: string;
  emptyHint?: React.ReactNode;
  children: (d: T) => React.ReactNode;
}) {
  if (load.error) return <ErrorState error={load.error} onRetry={load.reload} />;
  if (load.data === null) return <Loading />;
  if (empty && empty(load.data))
    return <Empty title={emptyTitle ?? "Nothing here yet"} hint={emptyHint} />;
  return <>{children(load.data)}</>;
}

/* ---------------------------------------------------------------- layout bits */

export const PageHeader: React.FC<{
  title: string;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <div className="flex flex-wrap items-end justify-between gap-3">
    <div>
      <h1 className="text-xl font-semibold tracking-tight text-white">{title}</h1>
      {subtitle && <p className="mt-0.5 max-w-3xl text-sm text-slate-400">{subtitle}</p>}
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
  </div>
);

export const Stat: React.FC<{
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  accent?: "venom" | "violet" | "plain";
}> = ({ label, value, sub, accent = "plain" }) => (
  <div className="card p-4">
    <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">{label}</div>
    <div
      className={`mt-1 text-2xl font-semibold tabular-nums ${
        accent === "venom" ? "text-cyan-300" : accent === "violet" ? "text-violet-300" : "text-white"
      }`}
    >
      {value}
    </div>
    {sub && <div className="mt-0.5 text-[11px] text-slate-400">{sub}</div>}
  </div>
);

export const Sha: React.FC<{ value: string; n?: number }> = ({ value, n = 12 }) => (
  <span
    className="font-mono text-[11px] text-slate-300"
    title={`sha256:${value}\nSHA-256 checks byte integrity only, not correctness or exploitability.`}
  >
    sha256:{value.slice(0, n)}…
  </span>
);

export const When: React.FC<{ at: string | null | undefined }> = ({ at }) =>
  at ? (
    <time dateTime={at} className="tabular-nums text-slate-400" title={at}>
      {new Date(at.endsWith("Z") || at.includes("+") ? at : at + "Z").toLocaleString()}
    </time>
  ) : (
    <span className="text-slate-500">—</span>
  );

export const SimulatedBanner: React.FC = () => (
  <div className="flex items-center gap-2 rounded-lg border border-violet-400/40 bg-violet-500/10 px-3 py-2 text-xs text-violet-100">
    <KindBadge kind="simulated" />
    This engagement targets the isolated lab fixture on loopback. Results demonstrate the
    workflow and do not describe a real system.
  </div>
);

export const NeedEngagement: React.FC = () => (
  <Empty
    title="No assessment selected"
    hint="Select a project with an approved assessment in the header, or create one with the New Assessment wizard."
  />
);

export const Pill: React.FC<{ tone?: "ok" | "warn" | "bad" | "info" | "muted"; children: React.ReactNode }> = ({
  tone = "muted",
  children,
}) => {
  const cls = {
    ok: "border-cyan-400/40 bg-cyan-400/10 text-cyan-200",
    warn: "border-amber-400/40 bg-amber-400/10 text-amber-200",
    bad: "border-rose-400/50 bg-rose-500/10 text-rose-200",
    info: "border-violet-400/40 bg-violet-500/10 text-violet-200",
    muted: "border-slate-700 bg-slate-800/80 text-slate-300",
  }[tone];
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${cls}`}>
      {children}
    </span>
  );
};

export const label = (s: string) => s.replace(/_/g, " ");
