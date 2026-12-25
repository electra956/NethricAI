import React, { useEffect, useState } from "react";
import { Lock, ShieldCheck, AlertCircle, KeyRound } from "lucide-react";
import { apiFetch, ApiError, setStoredToken } from "../api.ts";
import type { User } from "../types.ts";

interface Props {
  onAuthenticated: (user: User) => void;
}

// Credential Management API (Chrome, Edge). Accounts live in the browser's own password
// manager, never in this app's code, image or storage. TypeScript's DOM lib omits these types.
interface SavedPassword extends Credential {
  readonly password?: string;
}
type PasswordCredentialCtor = new (data: { id: string; password: string; name?: string }) => Credential;
const PasswordCred: PasswordCredentialCtor | undefined =
  typeof window !== "undefined" && window.isSecureContext && navigator.credentials
    ? (window as unknown as { PasswordCredential?: PasswordCredentialCtor }).PasswordCredential
    : undefined;

export const AuthScreen: React.FC<Props> = ({ onAuthenticated }) => {
  const [hasUsers, setHasUsers] = useState<boolean | null>(null);
  const [mode, setMode] = useState<"login" | "register">("login");
  const [registrationOpen, setRegistrationOpen] = useState(false);
  // Dev-only prefill from frontend/.env.development.local (git- and docker-ignored).
  // Vite loads that file only in development mode, so builds never contain these values.
  const [email, setEmail] = useState(import.meta.env.DEV ? import.meta.env.VITE_DEV_LOGIN_EMAIL ?? "" : "");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState(
    import.meta.env.DEV ? import.meta.env.VITE_DEV_LOGIN_PASSWORD ?? "" : "",
  );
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

  const authenticate = async (email: string, password: string) => {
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
      if (PasswordCred) {
        // Offer to save the account in the browser's password manager; ignore refusals.
        navigator.credentials
          .store(new PasswordCred({ id: email, password, name: res.user.display_name }))
          .catch(() => undefined);
      }
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void authenticate(email, password);
  };

  // Opens the browser's own account chooser and signs in with the picked account.
  const pickAccount = async () => {
    setError(null);
    try {
      const cred = (await navigator.credentials.get({
        password: true,
        mediation: "required",
      } as CredentialRequestOptions)) as SavedPassword | null;
      if (!cred || cred.type !== "password" || !cred.password) {
        setError("No saved account was chosen. Sign in once and let the browser save it.");
        return;
      }
      setEmail(cred.id);
      setPassword(cred.password);
      await authenticate(cred.id, cred.password);
    } catch {
      setError("The browser could not open its saved accounts.");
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

          <form onSubmit={handleSubmit} className="space-y-4" method="post" action="#">
            {mode === "register" && (
              <div className="space-y-1.5">
                <label htmlFor="auth-name" className="text-xs font-medium text-slate-300">Display name</label>
                <input
                  id="auth-name"
                  name="name"
                  autoComplete="name"
                  className="input"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Security Lead"
                  required
                />
              </div>
            )}
            <div className="space-y-1.5">
              <label htmlFor="auth-email" className="text-xs font-medium text-slate-300">Email</label>
              <input
                id="auth-email"
                name="email"
                type="email"
                autoComplete="username"
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.com"
                required
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="auth-password" className="text-xs font-medium text-slate-300">Password</label>
              <input
                id="auth-password"
                name="password"
                type="password"
                autoComplete={mode === "register" ? "new-password" : "current-password"}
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

          {mode === "login" && PasswordCred && (
            <button
              type="button"
              className="btn-secondary w-full"
              onClick={() => void pickAccount()}
              disabled={busy}
              title="Choose an account saved in this browser's password manager"
            >
              <KeyRound className="h-4 w-4" />
              Saved accounts
            </button>
          )}
        </div>

        <p className="text-center text-xs text-slate-500">
          Authorized assessments only · Default-deny policy · Active validation off by default
        </p>
      </div>
    </div>
  );
};
