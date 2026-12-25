import React, { useEffect, useMemo, useState } from "react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project } from "../../types.ts";
import { Card, Chip, Kpi, MaturityBadge } from "../design/ui.tsx";
import { NeedEngagement, errMsg } from "../nethric/kit.tsx";
import type { Observation } from "../nethric/types.ts";
import type { Architecture } from "../workflow/model.ts";

interface ReconModules {
  modules: Array<{ id: string; description: string }>;
  formats: string[];
  origins: string[];
  approved_passive_sources: Array<{ id: string; description?: string; enabled?: boolean }>;
}

/**
 * Recon intelligence summary (Phase 10.6): what recon can do here and what it has recorded.
 * Everything comes from the recon module catalog, workflow architecture and recorded
 * observations; capability status distinguishes operational from unavailable.
 */
export const ReconOverview: React.FC<{ project: Project | null; engagement: Engagement | null; go: (t: string) => void }> = ({
  project,
  engagement,
  go,
}) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}` : null;
  const [mods, setMods] = useState<ReconModules | null>(null);
  const [arch, setArch] = useState<Architecture | null>(null);
  const [obs, setObs] = useState<Observation[] | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!base) return;
    Promise.all([
      apiFetch<ReconModules>("/api/v1/recon/modules"),
      apiFetch<Architecture>(`${base}/workflow/architecture`),
      apiFetch<Observation[]>(`${base}/recon/observations`),
    ])
      .then(([m, a, o]) => {
        setMods(m);
        setArch(a);
        setObs(o);
      })
      .catch((e) => setErr(errMsg(e)));
  }, [base]);

  const stats = useMemo(() => {
    const rows = obs ?? [];
    const by = (k: string) => rows.filter((o) => o.kind === k);
    const tech = Array.from(new Set(by("technology").map((o) => o.subject)));
    const forms = by("form");
    return {
      total: rows.length,
      inScope: rows.filter((o) => o.scope_status === "in_scope").length,
      denied: rows.filter((o) => o.scope_status !== "in_scope").length,
      endpoints: by("endpoint").length,
      forms: forms.length,
      authForms: forms.filter((o) => o.attributes.has_password_field === true).length,
      hosts: by("host").length,
      tech,
      bySource: Object.entries(
        rows.reduce<Record<string, number>>((acc, o) => ({ ...acc, [o.provenance.capability_id]: (acc[o.provenance.capability_id] ?? 0) + 1 }), {}),
      ),
      byModule: rows.reduce<Record<string, number>>((acc, o) => ({ ...acc, [o.module]: (acc[o.module] ?? 0) + 1 }), {}),
    };
  }, [obs]);

  if (!base || !engagement) return <NeedEngagement />;
  if (err) return <p className="text-sm text-rose-300" role="alert">{err}</p>;
  if (!mods || !arch || !obs) return <p className="text-sm text-slate-400" role="status">Loading recon intelligence…</p>;
  const reconNode = arch.nodes.find((n) => n.id === "recon");
  const browserNode = arch.nodes.find((n) => n.id === "browser");
  const fmt = (r: { scheme: string; host: string; port: number | null; path_prefix: string }) =>
    `${r.scheme}://${r.host}${r.port ? `:${r.port}` : ""}${r.path_prefix || ""}`;

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <Kpi label="Observations" value={stats.total} />
        <Kpi label="In scope" value={stats.inScope} tone="green" />
        <Kpi label="Out of scope / denied" value={stats.denied} tone={stats.denied ? "amber" : undefined} />
        <Kpi label="Endpoints" value={stats.endpoints} />
        <Kpi label="Forms (with password)" value={`${stats.forms} (${stats.authForms})`} hint="Forms with a password field suggest an authentication flow" />
        <Kpi label="Hosts" value={stats.hosts} />
      </div>

      <div className="grid gap-3 lg:grid-cols-3">
        <Card title="Target and approved scope">
          <div className="space-y-1 text-[12px] text-slate-300">
            <div className="truncate font-mono text-[11px] text-cyan-200">{engagement.target_url}</div>
            <div className="text-slate-400">Included</div>
            <ul className="font-mono text-[11px]">{engagement.scope.include.map((r) => <li key={fmt(r)} className="truncate">{fmt(r)}</li>)}</ul>
            {engagement.scope.exclude.length > 0 && (
              <>
                <div className="text-slate-400">Excluded</div>
                <ul className="font-mono text-[11px] text-slate-400">{engagement.scope.exclude.map((r) => <li key={fmt(r)} className="truncate">{fmt(r)}</li>)}</ul>
              </>
            )}
            <p className="pt-1 text-[10px] text-slate-500">Scope is frozen and digest-pinned. Changes need a new version and a new approval.</p>
          </div>
        </Card>

        <Card title="Recon capabilities">
          <ul className="space-y-1.5 text-[12px]">
            {reconNode && (
              <li className="flex items-center justify-between gap-2">
                <span className="text-slate-200">Inventory import</span>
                <MaturityBadge maturity={reconNode.maturity} title={reconNode.maturity_note} />
              </li>
            )}
            {browserNode && (
              <li className="flex items-center justify-between gap-2">
                <span className="text-slate-200">Authorized browser observation</span>
                <MaturityBadge maturity={browserNode.maturity} title={browserNode.maturity_note} />
              </li>
            )}
            <li className="flex items-center justify-between gap-2">
              <span className="text-slate-200">Active scanning / crawling</span>
              <Chip tone="gray">Not implemented</Chip>
            </li>
            <li className="flex items-center justify-between gap-2">
              <span className="text-slate-200">Approved passive sources</span>
              <Chip tone={mods.approved_passive_sources.length ? "green" : "gray"}>{mods.approved_passive_sources.length} listed</Chip>
            </li>
          </ul>
          <p className="mt-2 text-[10px] text-slate-500">Formats: {mods.formats.join(", ")}. Imports run as capability inventory.import with no network access.</p>
          <div className="mt-2 flex gap-3 text-[11px]">
            <button type="button" className="text-cyan-300 hover:underline" onClick={() => go("recon:import")}>Import assets</button>
            <button type="button" className="text-cyan-300 hover:underline" onClick={() => go("recon:browser")}>Browser observation</button>
          </div>
        </Card>

        <Card title="Technologies and provenance">
          <div className="space-y-2 text-[12px]">
            <div>
              <div className="text-slate-400">Technologies observed</div>
              {stats.tech.length ? (
                <div className="mt-1 flex flex-wrap gap-1">{stats.tech.slice(0, 12).map((t) => <Chip key={t} tone="gray">{t}</Chip>)}</div>
              ) : <div className="text-slate-500">None recorded</div>}
            </div>
            <div>
              <div className="text-slate-400">Collected by capability</div>
              <ul className="mt-1 space-y-0.5 font-mono text-[11px]">
                {stats.bySource.map(([k, v]) => <li key={k} className="flex justify-between"><span>{k}</span><span className="text-slate-400">{v}</span></li>)}
              </ul>
            </div>
          </div>
        </Card>
      </div>

      <Card title="Recon modules">
        <ul className="grid gap-1.5 md:grid-cols-2">
          {mods.modules.map((m) => (
            <li key={m.id} className="flex items-start justify-between gap-2 rounded-md border border-slate-800 px-2.5 py-1.5 text-[12px]">
              <span>
                <span className="font-mono text-[11px] text-slate-100">{m.id}</span>
                <span className="block text-[11px] text-slate-400">{m.description}</span>
              </span>
              <span className="shrink-0 text-[11px] tabular-nums text-slate-300">{stats.byModule[m.id] ?? 0} obs</span>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-[10px] text-slate-500">
          Every observation is untrusted data with provenance. Application features built from them are in the Application Map; inferred ones are hypotheses.
          {" "}<button type="button" className="text-cyan-300 hover:underline" onClick={() => go("mapping")}>Open map</button> (coverage is in its Coverage tab).
        </p>
      </Card>
    </div>
  );
};
