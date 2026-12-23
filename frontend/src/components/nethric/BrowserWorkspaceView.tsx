import React, { useState } from "react";
import { Globe, KeyRound, Play, ShieldCheck } from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project } from "../../types.ts";
import { ErrorState, Guard, KindBadge, NeedEngagement, PageHeader, Pill, When, errMsg, label, useLoad } from "./kit.tsx";
import type { SessionInfo } from "./types.ts";

interface PendingRequest {
  request_id: string;
  role_label: string;
  start_url: string;
}

interface NavResult {
  navigation: { url: string; status: number | null; title?: string | null };
  requests: Array<{ url: string; outcome: string; block_reason: string | null }>;
  observation_ids: string[];
  evidence_id: string | null;
}

export const BrowserWorkspaceView: React.FC<{ project: Project | null; engagement: Engagement | null }> = ({
  project,
  engagement,
}) => {
  const sessions = useLoad<SessionInfo[]>(
    () => (project ? apiFetch<SessionInfo[]>(`/api/v1/projects/${project.id}/browser/sessions`) : Promise.resolve([])),
    [project?.id],
  );
  const [role, setRole] = useState("user");
  const [pending, setPending] = useState<PendingRequest[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [url, setUrl] = useState("");
  const [nav, setNav] = useState<NavResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!project || !engagement) return <NeedEngagement />;
  const pb = `/api/v1/projects/${project.id}`;

  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const request = () =>
    act(async () => {
      const r = await apiFetch<PendingRequest>(`${pb}/engagements/${engagement.id}/browser/session-requests`, {
        method: "POST",
        body: JSON.stringify({ start_url: engagement.target_url, role_label: role, extra_auth_paths: ["/mfa"] }),
      });
      setPending((p) => [...p, r]);
    });

  const approve = (id: string) =>
    act(async () => {
      await apiFetch(`${pb}/browser/session-requests/${id}/approve`, { method: "POST" });
      setPending((p) => p.map((x) => (x.request_id === id ? { ...x, role_label: x.role_label + " ✓" } : x)));
    });

  const open = (id: string) =>
    act(async () => {
      const s = await apiFetch<SessionInfo>(`${pb}/browser/session-requests/${id}/open`, { method: "POST" });
      setPending((p) => p.filter((x) => x.request_id !== id));
      setActive(s.session_id);
      setUrl(engagement.target_url);
      sessions.reload();
    });

  const navigate = () =>
    act(async () => {
      if (!active) return;
      setNav(await apiFetch<NavResult>(`${pb}/browser/sessions/${active}/navigate`, { method: "POST", body: JSON.stringify({ url }) }));
      sessions.reload();
    });

  const logout = (sid: string) =>
    act(async () => {
      await apiFetch(`${pb}/browser/sessions/${sid}/logout`, { method: "POST" });
      if (active === sid) setActive(null);
      sessions.reload();
    });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Browser workspace"
        subtitle="Analyst-led browsing under an approved session: a request is approved by a different person, every request passes the scope guard, and captures are sanitized (no field, cookie or header values)."
      />
      {err && <ErrorState error={err} />}

      <section className="card space-y-3 p-5">
        <h2 className="text-sm font-semibold text-white">1 · Request a session</h2>
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs text-slate-400" htmlFor="role">Test role</label>
          <input id="role" className="input !w-40" value={role} onChange={(e) => setRole(e.target.value)} />
          <span className="font-mono text-xs text-slate-400">{engagement.target_url}</span>
          <button type="button" className="btn-primary" disabled={busy || !role.trim()} onClick={request}>
            <Play className="h-4 w-4" /> Request
          </button>
        </div>
        {pending.length > 0 && (
          <ul className="space-y-2">
            {pending.map((p) => (
              <li key={p.request_id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-400/30 bg-amber-400/5 p-3 text-xs">
                <span className="text-slate-200">
                  <Pill tone="warn">awaiting approval</Pill> role {p.role_label} · <span className="font-mono">{p.request_id}</span>
                </span>
                <span className="flex gap-2">
                  <button type="button" className="btn-secondary !py-1 text-xs" disabled={busy} onClick={() => approve(p.request_id)}>
                    <ShieldCheck className="h-3.5 w-3.5" /> Approve (approver)
                  </button>
                  <button type="button" className="btn-secondary !py-1 text-xs" disabled={busy} onClick={() => open(p.request_id)}>
                    Open session
                  </button>
                </span>
              </li>
            ))}
          </ul>
        )}
        <p className="text-[11px] text-slate-500">
          The requester cannot approve their own request; the backend refuses self-approval. Role credentials are stored
          in the vault (<KeyRound className="inline h-3 w-3" /> SecretRef) and are never shown or logged.
        </p>
      </section>

      {active && (
        <section className="card space-y-3 p-5">
          <h2 className="text-sm font-semibold text-white">2 · Navigate (session {active.slice(0, 12)}…)</h2>
          <div className="flex flex-wrap gap-2">
            <input className="input flex-1 font-mono text-xs" value={url} onChange={(e) => setUrl(e.target.value)} aria-label="URL" />
            <button type="button" className="btn-primary" disabled={busy} onClick={navigate}>
              <Globe className="h-4 w-4" /> Go
            </button>
          </div>
          {nav && (
            <div className="space-y-2 text-xs">
              <div className="text-slate-300">
                {nav.navigation.url} → HTTP {nav.navigation.status ?? "—"} · {nav.observation_ids.length} observation(s) · evidence{" "}
                <span className="font-mono">{nav.evidence_id ?? "—"}</span>
              </div>
              <ul className="max-h-56 space-y-1 overflow-y-auto">
                {nav.requests.map((r, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <Pill tone={r.outcome === "blocked" ? "bad" : "ok"}>{r.outcome}</Pill>
                    <span className="break-all font-mono text-slate-300">{r.url}</span>
                    {r.block_reason && <span className="text-rose-300">{label(r.block_reason)}</span>}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-white">Sessions</h2>
        <Guard load={sessions} empty={(d) => d.length === 0} emptyTitle="No sessions yet"
          emptyHint="Sessions appear after a request is approved and opened. The browser driver must be configured by an administrator.">
          {(list) => (
            <div className="card overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="p-3">Role</th>
                    <th className="p-3">Status</th>
                    <th className="p-3">Auth</th>
                    <th className="p-3">Requests</th>
                    <th className="p-3">Opened</th>
                    <th className="p-3" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {list.map((s) => (
                    <tr key={s.session_id}>
                      <td className="p-3 font-medium text-white">
                        {s.role_label} <KindBadge kind="untrusted" text="captures untrusted" />
                      </td>
                      <td className="p-3">
                        <Pill tone={s.status === "active" ? "ok" : "muted"}>{label(s.status)}</Pill>
                        {s.status_reason && <div className="mt-1 text-[11px] text-slate-500">{label(s.status_reason)}</div>}
                      </td>
                      <td className="p-3 text-slate-300">{label(s.auth_state)}</td>
                      <td className="p-3 tabular-nums text-slate-300">
                        {s.requests_permitted} ok · <span className={s.requests_blocked ? "text-amber-300" : ""}>{s.requests_blocked} blocked</span>
                      </td>
                      <td className="p-3"><When at={s.opened_at} /></td>
                      <td className="p-3 text-right">
                        {s.status === "active" && (
                          <span className="flex justify-end gap-2">
                            <button type="button" className="text-cyan-300 hover:underline" onClick={() => { setActive(s.session_id); setUrl(engagement.target_url); }}>
                              Use
                            </button>
                            <button type="button" className="text-rose-300 hover:underline" onClick={() => logout(s.session_id)}>
                              End
                            </button>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Guard>
      </section>
    </div>
  );
};
