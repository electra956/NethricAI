import React, { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Cpu,
  KeyRound,
  Play,
  Plus,
  Trash2,
  ShieldAlert,
} from "lucide-react";
import { apiFetch, ApiError } from "../api.ts";
import type { ModelConfig, ModelTestResult, Project, ProviderSpec } from "../types.ts";

interface Props {
  project: Project;
  onChanged: () => void;
}

export const ModelSettingsView: React.FC<Props> = ({ project, onChanged }) => {
  const [providers, setProviders] = useState<ProviderSpec[]>([]);
  const [configs, setConfigs] = useState<ModelConfig[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [provider, setProvider] = useState("mock");
  const [modelName, setModelName] = useState("mock-recon-v1");
  const [displayName, setDisplayName] = useState("Deterministic Mock");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiVersion, setApiVersion] = useState("2024-10-21");
  const [apiKey, setApiKey] = useState("");
  const [isDefault, setIsDefault] = useState(true);
  // Phase 11.1 limits applied when an agent calls this model.
  const [maxOutput, setMaxOutput] = useState(1024);
  const [timeoutS, setTimeoutS] = useState(60);
  const [tokenBudget, setTokenBudget] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ModelTestResult>>({});

  const load = async () => {
    const [prov, cfgs] = await Promise.all([
      apiFetch<ProviderSpec[]>("/api/v1/models/providers"),
      apiFetch<ModelConfig[]>(`/api/v1/projects/${project.id}/models`),
    ]);
    setProviders(prov);
    setConfigs(cfgs);
  };

  useEffect(() => {
    load().catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load models"));
  }, [project.id]);

  const activeSpec = providers.find((p) => p.kind === provider);

  const handleProviderChange = (next: string) => {
    setProvider(next);
    const spec = providers.find((p) => p.kind === next);
    if (spec) {
      setModelName(spec.default_model);
      setDisplayName(spec.display_name);
      setBaseUrl(spec.default_base_url ?? "");
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      await apiFetch<ModelConfig>(`/api/v1/projects/${project.id}/models`, {
        method: "POST",
        body: JSON.stringify({
          provider,
          model_name: modelName.trim(),
          display_name: displayName.trim(),
          base_url: baseUrl.trim() || null,
          api_version: activeSpec?.requires_api_version ? apiVersion.trim() : null,
          api_key: apiKey.trim() || null,
          is_default: isDefault,
          enabled: true,
          max_output_tokens: maxOutput,
          timeout_seconds: timeoutS,
          token_budget: tokenBudget.trim() ? Number(tokenBudget) : null,
        }),
      });
      // Immediately clear write-only API key from component state.
      setApiKey("");
      setShowForm(false);
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save model configuration");
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (configId: string) => {
    setError(null);
    setBusyId(configId);
    try {
      const result = await apiFetch<ModelTestResult>(
        `/api/v1/projects/${project.id}/models/${configId}/test`,
        { method: "POST" },
      );
      setTestResults((prev) => ({ ...prev, [configId]: result }));
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Model test request failed");
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (configId: string) => {
    setError(null);
    try {
      await apiFetch(`/api/v1/projects/${project.id}/models/${configId}`, { method: "DELETE" });
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">Model Gateway &amp; LLM Settings</h2>
          <p className="text-sm text-slate-400">
            API keys are encrypted at rest inside the backend vault and never returned or traced.
          </p>
        </div>
        <button type="button" className="btn-primary" onClick={() => setShowForm((s) => !s)}>
          <Plus className="h-4 w-4" /> Add Model Provider
        </button>
      </div>

      {!project.external_processing_allowed && (
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            <strong>External processing is OFF for this project.</strong> Deterministic mock and
            local Ollama models are allowed; external providers (OpenAI, Anthropic, Gemini, Azure)
            will be denied by the Model Gateway until explicitly enabled in project settings.
          </span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {showForm && (
        <form onSubmit={handleSave} className="card p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Configure Model Provider</h3>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Provider</label>
              <select
                className="input"
                value={provider}
                onChange={(e) => handleProviderChange(e.target.value)}
              >
                {providers.map((p) => (
                  <option key={p.kind} value={p.kind}>
                    {p.display_name} {p.external ? "(External)" : "(Local / Offline)"}
                  </option>
                ))}
              </select>
              {activeSpec && <p className="text-[11px] text-slate-500">{activeSpec.description}</p>}
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Display name</label>
              <input
                className="input"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Model name / deployment</label>
              <input
                className="input font-mono"
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                list="sample-models"
                required
              />
              {activeSpec && activeSpec.sample_models.length > 0 && (
                <datalist id="sample-models">
                  {activeSpec.sample_models.map((m) => (
                    <option key={m} value={m} />
                  ))}
                </datalist>
              )}
            </div>

            {(activeSpec?.requires_base_url || provider !== "mock") && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  Base URL {activeSpec?.requires_base_url ? "(required)" : "(optional)"}
                </label>
                <input
                  className="input font-mono"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder={activeSpec?.default_base_url ?? "https://..."}
                  required={activeSpec?.requires_base_url}
                />
              </div>
            )}

            {activeSpec?.requires_api_version && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Azure API version</label>
                <input
                  className="input font-mono"
                  value={apiVersion}
                  onChange={(e) => setApiVersion(e.target.value)}
                  required
                />
              </div>
            )}

            {provider !== "mock" && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  API key (write-only; encrypted in backend vault)
                </label>
                <input
                  type="password"
                  className="input font-mono"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="sk-..."
                  autoComplete="new-password"
                />
              </div>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <label className="space-y-1 text-xs text-slate-300">
              <span>Max output tokens per call</span>
              <input className="input" type="number" min={64} max={8192} value={maxOutput}
                onChange={(e) => setMaxOutput(Number(e.target.value))} />
            </label>
            <label className="space-y-1 text-xs text-slate-300">
              <span>Timeout (seconds)</span>
              <input className="input" type="number" min={1} max={300} value={timeoutS}
                onChange={(e) => setTimeoutS(Number(e.target.value))} />
            </label>
            <label className="space-y-1 text-xs text-slate-300">
              <span>Token budget (optional)</span>
              <input className="input" type="number" min={1} placeholder="no cap" value={tokenBudget}
                onChange={(e) => setTokenBudget(e.target.value)} />
            </label>
          </div>
          <p className="text-[11px] text-slate-500">
            Applied when an agent assigned to this model calls it. The engagement's token budget
            always applies too. Cost in currency is not estimated (no price data is stored).
          </p>

          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={isDefault}
              onChange={(e) => setIsDefault(e.target.checked)}
            />
            Set as default model for this project
          </label>

          <div className="flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => setShowForm(false)}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={saving}>
              {saving ? "Encrypting & Saving..." : "Save Configuration"}
            </button>
          </div>
        </form>
      )}

      {configs.length === 0 ? (
        <div className="card p-10 text-center space-y-2">
          <Cpu className="mx-auto h-8 w-8 text-slate-600" />
          <p className="text-sm text-slate-300">No models configured for this project yet.</p>
          <p className="text-xs text-slate-500">
            Add the Deterministic Mock provider first to verify the Model Gateway offline.
          </p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {configs.map((cfg) => {
            const liveTest = testResults[cfg.id];
            const statusText = liveTest
              ? liveTest.ok
                ? "ok"
                : "failed"
              : cfg.last_test_status;
            const preview = liveTest?.preview ?? cfg.last_test_preview;
            const errMsg = liveTest?.error ?? cfg.last_test_error;
            const latency = liveTest?.latency_ms ?? cfg.last_test_latency_ms;
            return (
              <div key={cfg.id} className="card p-5 space-y-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="font-medium text-white">{cfg.display_name}</h3>
                      {cfg.is_default && (
                        <span className="rounded-full bg-cyan-500/15 px-2 py-0.5 text-[10px] font-medium text-cyan-300">
                          default
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 font-mono text-xs text-slate-400">
                      {cfg.provider} / {cfg.model_name}
                    </p>
                  </div>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      cfg.external
                        ? "bg-amber-500/15 text-amber-300"
                        : "bg-emerald-500/15 text-emerald-300"
                    }`}
                  >
                    {cfg.external ? "external" : "offline/local"}
                  </span>
                </div>

                <div className="flex flex-wrap gap-3 text-[11px] text-slate-400">
                  <span>≤{cfg.max_output_tokens} output tokens</span>
                  <span>timeout {cfg.timeout_seconds}s</span>
                  <span>
                    tokens used {cfg.tokens_used.toLocaleString()}
                    {cfg.token_budget ? ` / ${cfg.token_budget.toLocaleString()}` : " (no cap)"}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
                  <span className="flex items-center gap-1.5">
                    <KeyRound className="h-3.5 w-3.5 text-slate-500" />
                    {cfg.secret_configured ? (
                      <span className="font-mono text-emerald-300">{cfg.secret_masked_hint}</span>
                    ) : (
                      <span>No key stored</span>
                    )}
                  </span>
                  {statusText && (
                    <span
                      className={`flex items-center gap-1 font-medium ${
                        statusText === "ok" ? "text-emerald-300" : "text-rose-300"
                      }`}
                    >
                      {statusText === "ok" ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        <AlertCircle className="h-3.5 w-3.5" />
                      )}
                      {statusText} {latency !== null ? `(${latency}ms)` : ""}
                    </span>
                  )}
                </div>

                {preview && statusText === "ok" && (
                  <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-200/90 whitespace-pre-wrap">
                    {preview}
                  </pre>
                )}
                {errMsg && statusText === "failed" && (
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 font-mono text-[11px] text-rose-200 break-words">
                    {errMsg}
                  </div>
                )}

                <div className="flex items-center justify-between border-t border-slate-800/80 pt-3">
                  <button
                    type="button"
                    className="btn-secondary text-xs"
                    disabled={busyId === cfg.id}
                    onClick={() => handleTest(cfg.id)}
                  >
                    <Play className="h-3.5 w-3.5" />
                    {busyId === cfg.id ? "Testing..." : "Test Model"}
                  </button>
                  <button
                    type="button"
                    className="rounded-lg p-1.5 text-slate-500 transition hover:bg-rose-500/10 hover:text-rose-300"
                    onClick={() => handleDelete(cfg.id)}
                    title="Delete configuration"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
