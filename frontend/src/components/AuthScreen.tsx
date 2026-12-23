import React, { useEffect, useState } from "react";
import { Lock, ShieldCheck, AlertCircle } from "lucide-react";
import { apiFetch, ApiError, setStoredToken } from "../api.ts";
import type { User } from "../types.ts";

interface Props {
  onAuthenticated: (user: User) => void;
}

export const AuthScreen: React.FC<Props> = ({ onAuthenticated }) => {
  const [hasUsers, setHasUsers] = useState<boolean | null>(null);
  const [mode, setMode] = useState<"login" | "register">("login");
  const [registrationOpen, setRegistrationOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    apiFetch<{ has_users: boolean; registration_open?: boolean }>("/api/v1/auth/status")
      .then((res) => {
        setHasUsers(res.has_users);
        setRegistrationOpen(Boolean(res.registration_open));
        if (!res.has_users) {
          setMode("register");
        }
      })
      .catch(() => setHasUsers(true));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const path = mode === "register" ? "/api/v1/auth/register" : "/api/v1/auth/login";
      const body =
        mode === "register"
          ? { email, display_name: displayName || email.split("@")[0], password }
          : { email, password };
      const res = await apiFetch<{ access_token: string; user: User }>(path, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setStoredToken(res.access_token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center space-y-2">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">Nethric <span className="text-cyan-400">AI</span></h1>
          <p className="text-sm text-slate-400">
            Policy-governed workbench for authorized web, API &amp; AI assessments.
          </p>
        </div>

        <div className="card p-6 space-y-5">
          {hasUsers === false && (
            <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-2.5 text-xs text-cyan-200">
              First-run setup: the first registered account becomes the workspace administrator.
              After that, administrators create accounts in Settings.
            </div>
          )}

          {registrationOpen && (
          <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-1 text-sm">
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`flex-1 rounded-md py-1.5 font-medium transition ${
                mode === "login"
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`flex-1 rounded-md py-1.5 font-medium transition ${
                mode === "register"
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Create account
            </button>
          </div>
          )}
          {!registrationOpen && hasUsers && (
            <p className="text-xs text-slate-400">
              Accounts are created by an administrator. Ask your workspace admin for access.
            </p>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === "register" && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Display name</label>
                <input
                  className="input"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Security Lead"
                  required
                />
              </div>
            )}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Email</label>
              <input
                type="email"
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.com"
                required
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Password</label>
              <input
                type="password"
                className="input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === "register" ? "Minimum 12 characters" : "••••••••"}
                minLength={mode === "register" ? 12 : 1}
                required
              />
            </div>

            {error && (
              <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <button type="submit" className="btn-primary w-full" disabled={busy}>
              <Lock className="h-4 w-4" />
              {busy ? "Please wait..." : mode === "register" ? "Create account" : "Sign in"}
            </button>
          </form>
        </div>

        <p className="text-center text-xs text-slate-500">
          Authorized assessments only · Default-deny policy · Active validation off by default
        </p>
      </div>
    </div>
  );
};
