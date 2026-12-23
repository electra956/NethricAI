import React, { useState } from "react";
import { apiFetch } from "../../api.ts";
import type { PolicyStatus, Project, User } from "../../types.ts";
import { ModelSettingsView } from "../ModelSettingsView.tsx";
import { ErrorState, Guard, PageHeader, Pill, errMsg, label, useLoad } from "./kit.tsx";

const ROLES = ["admin", "analyst", "reviewer", "engagement_approver", "action_approver"];

interface AdminUser {
  id: string;
  email: string;
  display_name: string;
  roles: string[];
}

export const SettingsView: React.FC<{
  project: Project | null;
  user: User;
  policy: PolicyStatus | null;
  onPolicyChanged: () => void;
  onProjectChanged: () => void;
}> = ({ project, user, policy, onPolicyChanged, onProjectChanged }) => {
  const isAdmin = user.roles.includes("admin");
  const users = useLoad<AdminUser[]>(
    () => (isAdmin ? apiFetch<AdminUser[]>("/api/v1/admin/users") : Promise.resolve([])),
    [isAdmin],
  );
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [nu, setNu] = useState({ email: "", display_name: "", password: "", role: "analyst" });
  const [killReason, setKillReason] = useState("");

  const call = async (fn: () => Promise<unknown>, ok: string) => {
    setErr(null);
    setMsg(null);
    try {
      await fn();
      setMsg(ok);
      users.reload();
      onPolicyChanged();
    } catch (e) {
      setErr(errMsg(e));
    }
  };

  const createUser = (e: React.FormEvent) => {
    e.preventDefault();
    call(() => apiFetch("/api/v1/admin/users", { method: "POST", body: JSON.stringify({
      email: nu.email, display_name: nu.display_name || nu.email.split("@")[0],
      password: nu.password, roles: [nu.role] }) }).then(() =>
      setNu({ email: "", display_name: "", password: "", role: "analyst" })),
      "Account created. Share the initial password through a secure channel.");
  };

  const enable = async (id: string) => {
    setErr(null);
    try {
      await apiFetch(`/api/v1/admin/capabilities/${id}/enable`, { method: "POST" });
      onPolicyChanged();
    } catch (e) {
      setErr(errMsg(e));
    }
  };

  const toggleRole = async (u: AdminUser, role: string) => {
    setErr(null);
    setMsg(null);
    const roles = u.roles.includes(role) ? u.roles.filter((r) => r !== role) : [...u.roles, role];
    try {
      const r = await apiFetch<{ note: string }>(`/api/v1/admin/users/${u.id}/roles`, { method: "POST", body: JSON.stringify({ roles }) });
      setMsg(r.note);
      users.reload();
    } catch (e) {
      setErr(errMsg(e));
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Settings" subtitle="Capability enablement, people and roles, and model providers. All changes are audited." />
      {err && <ErrorState error={err} />}

      <section className="card space-y-3 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">Capabilities</h2>
          <span className="text-[11px] text-slate-400">
            Catalogued, disabled by default, enabled per capability by an administrator. Active validation stays{" "}
            {policy?.active_validation_enabled ? "ON" : "off"}.
          </span>
        </div>
        {!policy ? (
          <p className="text-xs text-slate-400">Policy status unavailable.</p>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] uppercase tracking-wider text-slate-400">
              <tr><th className="py-2">Capability</th><th>Category</th><th>Network</th><th>Risk</th><th>Status</th><th /></tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {policy.capabilities.map((c) => (
                <tr key={c.id}>
                  <td className="py-2 font-mono text-slate-200">{c.id}</td>
                  <td className="text-slate-300">{label(c.category)}</td>
                  <td className="text-slate-300">{label(c.network)}</td>
                  <td><Pill tone={c.risk === "low" ? "muted" : c.risk === "medium" ? "warn" : "bad"}>{c.risk}</Pill></td>
                  <td><Pill tone={c.enabled ? "ok" : "muted"}>{c.enabled ? "enabled" : "disabled"}</Pill></td>
                  <td className="text-right">
                    {isAdmin && !c.enabled && (
                      <button type="button" className="text-cyan-300 hover:underline" onClick={() => enable(c.id)}>Enable</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card space-y-3 p-5">
        <h2 className="text-sm font-semibold text-white">People &amp; roles</h2>
        {!isAdmin ? (
          <p className="text-xs text-slate-400">Administrator role required. Your roles: {user.roles.join(", ")}.</p>
        ) : (
          <Guard load={users}>
            {(list) => (
              <div className="space-y-2">
                <form onSubmit={createUser} className="grid gap-2 rounded-lg border border-slate-800 p-3 md:grid-cols-[1fr_1fr_1fr_auto_auto]">
                  <input className="input" type="email" required placeholder="email" aria-label="New user email"
                    value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} />
                  <input className="input" placeholder="display name" aria-label="New user name"
                    value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} />
                  <input className="input" type="password" required minLength={12} placeholder="initial password (12+)"
                    aria-label="Initial password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
                  <select className="input" aria-label="Initial role" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>
                    {ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}
                  </select>
                  <button type="submit" className="btn-primary !py-1.5 text-xs">Create user</button>
                </form>
                {msg && <p className="text-xs text-cyan-300">{msg}</p>}
                {list.map((u) => (
                  <div key={u.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 p-2.5 text-xs">
                    <span className="w-48 truncate font-medium text-white" title={u.email}>{u.display_name}</span>
                    {ROLES.map((r) => (
                      <button key={r} type="button" disabled={u.id === user.id} onClick={() => toggleRole(u, r)}
                        aria-pressed={u.roles.includes(r)}
                        className={`rounded-md border px-2 py-0.5 text-[11px] disabled:opacity-50 ${u.roles.includes(r) ? "border-cyan-400/50 bg-cyan-400/10 text-cyan-200" : "border-slate-700 text-slate-400 hover:border-slate-500"}`}>
                        {label(r)}
                      </button>
                    ))}
                    {u.id === user.id ? (
                      <span className="text-[11px] text-slate-500">(you cannot change your own roles)</span>
                    ) : (
                      <span className="ml-auto flex gap-2 text-[11px]">
                        <button type="button" className="text-amber-300 hover:underline"
                          onClick={() => call(() => apiFetch(`/api/v1/admin/users/${u.id}/revoke-sessions`, { method: "POST" }), "Sessions revoked.")}>
                          Sign out everywhere
                        </button>
                        <button type="button" className="text-rose-300 hover:underline"
                          onClick={() => call(() => apiFetch(`/api/v1/admin/users/${u.id}/active`, { method: "POST", body: JSON.stringify({ active: false }) }), "Account deactivated.")}>
                          Deactivate
                        </button>
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Guard>
        )}
      </section>

      {isAdmin && (
        <section className="card space-y-3 border-rose-500/30 p-5">
          <h2 className="text-sm font-semibold text-white">Emergency stop</h2>
          <p className="text-xs text-slate-400">
            Engaging the global kill switch stops all execution immediately. It survives restarts and is
            released only by an operator with the service stopped (see docs/incident-response.md).
          </p>
          {policy?.kill_switch ? (
            <Pill tone="bad">kill switch engaged</Pill>
          ) : (
            <div className="flex flex-wrap gap-2">
              <input className="input flex-1" placeholder="Reason (required)" aria-label="Kill switch reason"
                value={killReason} onChange={(e) => setKillReason(e.target.value)} />
              <button type="button" className="rounded-lg bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
                disabled={killReason.trim().length < 5}
                onClick={() => call(() => apiFetch("/api/v1/admin/kill-switch", { method: "POST", body: JSON.stringify({ reason: killReason }) }), "Kill switch engaged.")}>
                Engage kill switch
              </button>
            </div>
          )}
        </section>
      )}

      {project ? (
        <ModelSettingsView project={project} onChanged={onProjectChanged} />
      ) : (
        <p className="text-xs text-slate-400">Select a project to configure model providers.</p>
      )}
    </div>
  );
};
