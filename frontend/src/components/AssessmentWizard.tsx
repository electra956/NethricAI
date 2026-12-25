import React, { useState } from "react";
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ShieldAlert,
  Target,
} from "lucide-react";
import { apiFetch, ApiError } from "../api.ts";
import type { Engagement, Project } from "../types.ts";
import { stepProblems } from "./wizardValidation.ts";

interface Props {
  project: Project;
  onCreated: (engagement: Engagement) => void;
  onCancel: () => void;
}

const TASK_CATEGORIES = [
  {
    id: "inventory",
    label: "Approved Asset Inventory",
    desc: "Offline import and structuring of approved assets (`inventory.import`).",
  },
  {
    id: "analyst_mapping",
    label: "Analyst-Directed Mapping",
    desc: "Single-URL fetches & browser snapshots via policy gate (`mapping.*`).",
  },
  {
    id: "evidence_review",
    label: "Evidence Review",
    desc: "Offline provenance, redaction, and SHA-256 integrity checks (`evidence.review`).",
  },
  {
    id: "reporting",
    label: "Offline Reporting",
    desc: "Export reviewed findings only with explicit limitations (`report.docx`).",
  },
] as const;

export const AssessmentWizard: React.FC<Props> = ({ project, onCreated, onCancel }) => {
  const [step, setStep] = useState(1);
  const [name, setName] = useState("");
  const [targetUrl, setTargetUrl] = useState("https://app.example.com");
  const [targetKind, setTargetKind] = useState<"web_origin" | "api_base" | "ai_endpoint">("web_origin");
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [environment, setEnvironment] = useState<"production" | "isolated_lab">("production");
  const [authRef, setAuthRef] = useState("");
  const [approvedAssets, setApprovedAssets] = useState("");
  const [exclusions, setExclusions] = useState("");
  const [labHosts, setLabHosts] = useState("");
  const [categories, setCategories] = useState<string[]>([
    "inventory",
    "analyst_mapping",
    "evidence_review",
  ]);
  const [maxRequests, setMaxRequests] = useState(200);
  const [maxWallSeconds, setMaxWallSeconds] = useState(3600);
  const [maxTokens, setMaxTokens] = useState(200000);
  const [maxTasks, setMaxTasks] = useState(50);
  const [externalAllowed, setExternalAllowed] = useState(false);
  const [traceExportAllowed, setTraceExportAllowed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const problems = stepProblems({ targetUrl, authRef, approvedAssets, exclusions });
  const blocking = (n: number): string[] => (n === 1 || n === 2 ? problems[n] : []);
  // A later step can be opened only when every earlier step is valid.
  const firstInvalidBefore = (n: number): number | null => {
    for (let i = 1; i < n; i++) if (blocking(i).length) return i;
    return null;
  };
  const allProblems = [...problems[1], ...problems[2]];

  const toggleCategory = (id: string) => {
    setCategories((prev) => (prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id]));
  };

  const splitLines = (raw: string) =>
    raw
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

  const handleSubmit = async () => {
    setError(null);
    setBusy(true);
    try {
      const created = await apiFetch<Engagement>(`/api/v1/projects/${project.id}/engagements`, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim() || "Authorized Assessment",
          target_url: targetUrl.trim(),
          target_kind: targetKind,
          include_subdomains: includeSubdomains,
          authorization_reference: authRef.trim(),
          environment,
          approved_assets: splitLines(approvedAssets),
          exclusions: splitLines(exclusions),
          lab_hosts: environment === "isolated_lab" ? splitLines(labHosts) : [],
          task_categories: categories,
          budget: {
            max_requests: Number(maxRequests),
            max_wall_seconds: Number(maxWallSeconds),
            max_tokens: Number(maxTokens),
            max_tasks: Number(maxTasks),
          },
          external_processing_allowed: externalAllowed,
          allowed_model_providers: externalAllowed ? ["openai", "anthropic", "gemini"] : [],
          trace_export_allowed: traceExportAllowed,
        }),
      });
      onCreated(created);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save assessment");
    } finally {
      setBusy(false);
    }
  };

  const steps = ["Target & Env", "Auth & Scope", "Categories & Budgets", "Review & Pin"];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-semibold text-white">New Assessment Wizard</h2>
          <p className="text-sm text-slate-400">
            Project: <span className="text-slate-200">{project.name}</span> · Scope is
            digest-pinned and immutable once approved.
          </p>
        </div>
        <button type="button" onClick={onCancel} className="btn-secondary">
          Cancel
        </button>
      </div>

      {/* Stepper */}
      <div className="grid grid-cols-4 gap-3">
        {steps.map((label, idx) => {
          const n = idx + 1;
          const active = step === n;
          const done = step > n;
          return (
            <button
              key={label}
              type="button"
              onClick={() => setStep(firstInvalidBefore(n) ?? n)}
              className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-left text-xs font-medium transition ${
                active
                  ? "border-cyan-500/60 bg-cyan-500/10 text-cyan-200"
                  : done
                    ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-300"
                    : "border-slate-800 bg-slate-900/50 text-slate-500"
              }`}
            >
              <span className="flex h-5 w-5 items-center justify-center rounded-full border border-current text-[10px]">
                {done ? "✓" : n}
              </span>
              {label}
            </button>
          );
        })}
      </div>

      <div className="card p-6 space-y-5">
        {step === 1 && (
          <div className="space-y-4">
            <div className="flex items-center gap-2 text-sm font-medium text-cyan-300">
              <Target className="h-4 w-4" /> Primary Target &amp; Environment
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-1.5 md:col-span-2">
                <label className="text-xs font-medium text-slate-300">Assessment name</label>
                <input
                  className="input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Q4 Customer Portal Authorized Assessment"
                />
              </div>
              <div className="space-y-1.5 md:col-span-2">
                <label className="text-xs font-medium text-slate-300">Primary target URL</label>
                <input
                  className="input font-mono"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="https://app.example.com"
                />
                <p className="text-xs text-slate-500">
                  Validated with strict reject-don&apos;t-normalise parsing. Private/loopback/metadata
                  IPs and credentials in URLs are rejected in production.
                </p>
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Target kind</label>
                <select
                  className="input"
                  value={targetKind}
                  onChange={(e) => setTargetKind(e.target.value as typeof targetKind)}
                >
                  <option value="web_origin">Web Application Origin</option>
                  <option value="api_base">API Base URL</option>
                  <option value="ai_endpoint">AI Application Endpoint</option>
                </select>
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Environment</label>
                <select
                  className="input"
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value as typeof environment)}
                >
                  <option value="production">Production (no active validation)</option>
                  <option value="isolated_lab">Isolated Local Lab</option>
                </select>
              </div>
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={includeSubdomains}
                onChange={(e) => setIncludeSubdomains(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-cyan-500"
              />
              Opt-in to subdomains matching primary target host
            </label>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">
                Authorization reference (required)
              </label>
              <input
                className="input"
                value={authRef}
                onChange={(e) => setAuthRef(e.target.value)}
                placeholder="SOW-2026-042 / Signed Rules of Engagement"
                required
              />
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  Additional approved assets (one URL per line)
                </label>
                <textarea
                  className="input h-32 font-mono text-xs"
                  value={approvedAssets}
                  onChange={(e) => setApprovedAssets(e.target.value)}
                  placeholder="https://api.example.com/v1"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  Explicit exclusions (one URL per line)
                </label>
                <textarea
                  className="input h-32 font-mono text-xs"
                  value={exclusions}
                  onChange={(e) => setExclusions(e.target.value)}
                  placeholder="https://app.example.com/billing"
                />
              </div>
            </div>
            {environment === "isolated_lab" && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-amber-300">
                  Declared isolated lab hosts (one hostname/IP per line)
                </label>
                <textarea
                  className="input h-20 font-mono text-xs"
                  value={labHosts}
                  onChange={(e) => setLabHosts(e.target.value)}
                  placeholder="127.0.0.1"
                />
              </div>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="space-y-5">
            <div className="space-y-2.5">
              <div className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Task categories (mapped to disabled catalog capabilities)
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                {TASK_CATEGORIES.map((cat) => {
                  const selected = categories.includes(cat.id);
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => toggleCategory(cat.id)}
                      className={`rounded-lg border p-3 text-left transition ${
                        selected
                          ? "border-cyan-500/60 bg-cyan-500/10"
                          : "border-slate-800 bg-slate-950/50 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-sm font-medium text-white">{cat.label}</span>
                        {selected && <CheckCircle2 className="h-4 w-4 text-cyan-400" />}
                      </div>
                      <p className="mt-1 text-xs text-slate-400">{cat.desc}</p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-2.5">
              <div className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Finite execution budgets (hard ceilings enforced server-side)
              </div>
              <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">Max requests</label>
                  <input
                    type="number"
                    min={1}
                    max={100000}
                    className="input font-mono"
                    value={maxRequests}
                    onChange={(e) => setMaxRequests(Number(e.target.value))}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">Max wall (sec)</label>
                  <input
                    type="number"
                    min={1}
                    max={604800}
                    className="input font-mono"
                    value={maxWallSeconds}
                    onChange={(e) => setMaxWallSeconds(Number(e.target.value))}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">Max tokens</label>
                  <input
                    type="number"
                    min={1}
                    max={50000000}
                    className="input font-mono"
                    value={maxTokens}
                    onChange={(e) => setMaxTokens(Number(e.target.value))}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">Max tasks</label>
                  <input
                    type="number"
                    min={1}
                    max={10000}
                    className="input font-mono"
                    value={maxTasks}
                    onChange={(e) => setMaxTasks(Number(e.target.value))}
                  />
                </div>
              </div>
            </div>

            <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 text-xs">
              <label className="flex items-center gap-2 text-slate-200">
                <input
                  type="checkbox"
                  checked={externalAllowed}
                  disabled={!project.external_processing_allowed}
                  onChange={(e) => setExternalAllowed(e.target.checked)}
                />
                Allow external LLM processing for this engagement
                {!project.external_processing_allowed && (
                  <span className="text-amber-400">(disabled at project level)</span>
                )}
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={traceExportAllowed}
                  onChange={(e) => setTraceExportAllowed(e.target.checked)}
                />
                Allow redacted trace export (opt-in)
              </label>
            </div>
          </div>
        )}

        {step === 4 && (
          <div className="space-y-4">
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200 flex items-start gap-2">
              <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
              <span>
                Saving pins this engagement scope with a SHA-256 digest (verifies byte integrity
                only). Execution workers remain disabled in Phase 2 — no scanning or target traffic
                will occur.
              </span>
            </div>
            <dl className="grid gap-3 text-sm md:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <dt className="text-xs text-slate-400">Assessment</dt>
                <dd className="font-medium text-white">{name || "Authorized Assessment"}</dd>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <dt className="text-xs text-slate-400">Target URL</dt>
                <dd className="font-mono text-xs text-cyan-300 break-all">{targetUrl}</dd>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <dt className="text-xs text-slate-400">Authorization reference</dt>
                <dd className="text-white">{authRef || "Missing!"}</dd>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <dt className="text-xs text-slate-400">Environment &amp; categories</dt>
                <dd className="text-white">
                  {environment} · {categories.join(", ")}
                </dd>
              </div>
            </dl>
          </div>
        )}

        {error && (
          <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {blocking(step).length > 0 && (
          <ul className="space-y-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-100" role="alert" data-testid="wizard-problems">
            {blocking(step).map((m) => <li key={m}>{m}</li>)}
          </ul>
        )}
        {step === 4 && allProblems.length > 0 && (
          <p className="text-xs text-amber-200" role="alert">Fix the problems on the earlier steps before saving.</p>
        )}

        <div className="flex items-center justify-between border-t border-slate-800 pt-4">
          <button
            type="button"
            className="btn-secondary"
            disabled={step === 1}
            onClick={() => setStep((s) => Math.max(1, s - 1))}
          >
            <ArrowLeft className="h-4 w-4" /> Back
          </button>
          {step < 4 ? (
            <button
              type="button"
              className="btn-primary"
              disabled={blocking(step).length > 0}
              title={blocking(step).length ? "Fix the problems listed above first" : undefined}
              onClick={() => setStep((s) => Math.min(4, s + 1))}
            >
              Next <ArrowRight className="h-4 w-4" />
            </button>
          ) : (
            <button
              type="button"
              className="btn-primary"
              disabled={busy || allProblems.length > 0 || categories.length === 0}
              onClick={handleSubmit}
            >
              <CheckCircle2 className="h-4 w-4" />
              {busy ? "Validating & Pinning..." : "Save & Pin Assessment"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
