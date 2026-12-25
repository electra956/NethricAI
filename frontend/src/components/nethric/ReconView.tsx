import React, { useMemo, useState } from "react";
import { Upload } from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project } from "../../types.ts";
import { ErrorState, Guard, KindBadge, NeedEngagement, PageHeader, Pill, errMsg, label, useLoad } from "./kit.tsx";
import type { Observation } from "./types.ts";

const SCOPE_TONE: Record<string, "ok" | "warn" | "bad" | "muted"> = {
  in_scope: "ok",
  excluded: "warn",
  boundary_denied: "bad",
  out_of_scope: "bad",
};

export const ReconView: React.FC<{
  project: Project | null;
  engagement: Engagement | null;
  /** Phase 10.6 Recon workspace tabs: show only the import form or only the observations. */
  section?: "all" | "import" | "observations";
}> = ({ project, engagement, section = "all" }) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}` : null;
  const obs = useLoad<Observation[]>(
    () => (base ? apiFetch<Observation[]>(`${base}/recon/observations`) : Promise.resolve([])),
    [base],
  );
  const [scope, setScope] = useState("all");
  const [q, setQ] = useState("");
  const [content, setContent] = useState("");
  const [fmt, setFmt] = useState("lines");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const rows = useMemo(
    () =>
      (obs.data ?? []).filter(
        (o) => (scope === "all" || o.scope_status === scope) && (!q || o.subject.toLowerCase().includes(q.toLowerCase())),
      ),
    [obs.data, scope, q],
  );

  if (!base) return <NeedEngagement />;

  const runImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const r = await apiFetch<{ status: string; observation_ids: string[]; evidence_id: string }>(`${base}/recon/imports`, {
        method: "POST",
        body: JSON.stringify({
          origin: engagement?.environment === "isolated_lab" ? "lab_fixture" : "inventory_export",
          source_label: "dashboard_import",
          format: fmt,
          modules: ["domain_inventory", "content_endpoints"],
          content,
        }),
      });
      setMsg(`Import ${r.status}: ${r.observation_ids.length} observation(s), evidence ${r.evidence_id}`);
      setContent("");
      obs.reload();
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {section === "all" && (
        <PageHeader
          title="Recon inventory"
          subtitle="Approved inventory imports and analyst captures. Every row is an untrusted observation with provenance. Scope status is decided by the policy service, not by this page."
        />
      )}
      {section !== "observations" && (
      <form onSubmit={runImport} className="card space-y-3 p-5">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Import an approved inventory export</h2>
          <span className="text-[11px] text-slate-400">runs as capability inventory.import (no network)</span>
        </div>
        <textarea
          className="input h-24 font-mono text-xs"
          placeholder={"One URL or host per line, e.g.\nhttp://127.0.0.1:8765/login"}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          aria-label="Inventory content"
        />
        <div className="flex flex-wrap items-center gap-2">
          <select className="input !w-auto" value={fmt} onChange={(e) => setFmt(e.target.value)} aria-label="Format">
            <option value="lines">lines</option>
            <option value="records_json">records_json</option>
          </select>
          <button type="submit" className="btn-primary" disabled={busy || !content.trim()}>
            <Upload className="h-4 w-4" /> {busy ? "Importing…" : "Import"}
          </button>
          {msg && <span className="text-xs text-cyan-300">{msg}</span>}
        </div>
        {err && <ErrorState error={err} />}
      </form>
      )}

      {section !== "import" && (<>
      <div className="flex flex-wrap items-center gap-2">
        <input className="input !w-64" placeholder="Filter subject…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter" />
        {["all", "in_scope", "excluded", "boundary_denied"].map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => setScope(s)}
            className={`rounded-md px-2.5 py-1 text-xs ${scope === s ? "bg-cyan-400/15 text-cyan-200" : "text-slate-400 hover:bg-slate-800"}`}
          >
            {label(s)} {s === "all" ? obs.data?.length ?? "" : obs.data?.filter((o) => o.scope_status === s).length ?? ""}
          </button>
        ))}
      </div>

      <Guard load={obs} empty={(d) => d.length === 0} emptyTitle="No observations yet"
        emptyHint="Import an approved inventory export (Import Assets tab), or capture pages in the Browser tab.">
        {() => (
          <div className="card overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="p-3">Subject</th>
                  <th className="p-3">Kind</th>
                  <th className="p-3">Scope</th>
                  <th className="p-3">Source</th>
                  <th className="p-3">Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {rows.slice(0, 300).map((o) => (
                  <tr key={o.id} className="align-top hover:bg-slate-900/60">
                    <td className="p-3">
                      <div className="flex items-center gap-2">
                        <KindBadge kind="observation" />
                        <span className="break-all font-mono text-slate-200">{o.subject}</span>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-500">{o.limitations[0]}</div>
                    </td>
                    <td className="p-3 text-slate-300">{label(o.kind)}</td>
                    <td className="p-3">
                      <Pill tone={SCOPE_TONE[o.scope_status] ?? "muted"}>{label(o.scope_status)}</Pill>
                      {o.scope_reason && <div className="mt-1 text-[11px] text-slate-500">{o.scope_reason}</div>}
                    </td>
                    <td className="p-3 text-slate-400">
                      {o.provenance.capability_id}
                      <div className="text-[11px] text-slate-500">{o.provenance.source_label}</div>
                    </td>
                    <td className="p-3 tabular-nums text-slate-400">×{o.sightings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length > 300 && <p className="p-3 text-[11px] text-slate-500">Showing 300 of {rows.length}.</p>}
          </div>
        )}
      </Guard>
      </>)}
    </div>
  );
};
