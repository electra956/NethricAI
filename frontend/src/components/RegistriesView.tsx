import React, { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, FileCode2, Lock, Plus, Shield } from "lucide-react";
import { apiFetch, ApiError } from "../api.ts";
import type { RegistryEntry, RegistryKind, User } from "../types.ts";

interface Props {
  user: User;
}

const TABS: Array<{ kind: RegistryKind; label: string }> = [
  { kind: "prompt", label: "Prompts" },
  { kind: "skill", label: "Skills (SKILL.md)" },
  { kind: "tool", label: "Tools (Policy Catalog)" },
  { kind: "agent", label: "Agents" },
];

export const RegistriesView: React.FC<Props> = ({ user }) => {
  const [kind, setKind] = useState<RegistryKind>("prompt");
  const [entries, setEntries] = useState<RegistryEntry[]>([]);
  const [selected, setSelected] = useState<RegistryEntry | null>(null);
  const [showNew, setShowNew] = useState(false);
  const [entryId, setEntryId] = useState("");
  const [version, setVersion] = useState("1.0.1");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [contentText, setContentText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const canEdit = user.roles.includes("admin") || user.roles.includes("reviewer");

  const load = async (targetKind: RegistryKind) => {
    setError(null);
    const rows = await apiFetch<RegistryEntry[]>(`/api/v1/registries/${targetKind}`);
    setEntries(rows);
    setSelected(rows[0] ?? null);
  };

  useEffect(() => {
    load(kind).catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load registry"));
  }, [kind]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const created = await apiFetch<RegistryEntry>(`/api/v1/registries/${kind}`, {
        method: "POST",
        body: JSON.stringify({
          entry_id: entryId.trim(),
          version: version.trim(),
          name: name.trim(),
          description: description.trim(),
          content_text: contentText,
        }),
      });
      setNotice(`Created ${created.kind} ${created.entry_id}@${created.version} (draft).`);
      setShowNew(false);
      await load(kind);
      setSelected(created);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create registry version");
    }
  };

  const handleReview = async (entry: RegistryEntry) => {
    setError(null);
    setNotice(null);
    try {
      const updated = await apiFetch<RegistryEntry>(
        `/api/v1/registries/${entry.kind}/${entry.entry_id}/${entry.version}/review`,
        { method: "POST" },
      );
      setNotice(`Marked ${updated.entry_id}@${updated.version} as reviewed.`);
      await load(kind);
      setSelected(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Review failed");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">Versioned Registries</h2>
          <p className="text-sm text-slate-400">
            Trusted instructions remain separated from untrusted context. Permissions stay in the
            policy service only.
          </p>
        </div>
        {kind !== "tool" && (
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              setShowNew((s) => !s);
              setError(null);
            }}
          >
            <Plus className="h-4 w-4" /> New Version
          </button>
        )}
      </div>

      <div className="flex flex-wrap gap-2">
        {TABS.map((t) => (
          <button
            key={t.kind}
            type="button"
            onClick={() => {
              setKind(t.kind);
              setShowNew(false);
            }}
            className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
              kind === t.kind
                ? "border-cyan-500/60 bg-cyan-500/10 text-cyan-200"
                : "border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {!canEdit && (
        <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-xs text-slate-400">
          <Lock className="h-3.5 w-3.5" /> Read-only view: editing or reviewing requires a human
          <span className="font-mono text-slate-200">admin</span> or{" "}
          <span className="font-mono text-slate-200">reviewer</span> role (backend-enforced).
        </div>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4" />
          <span>{notice}</span>
        </div>
      )}

      {showNew && (
        <form onSubmit={handleCreate} className="card p-5 space-y-3">
          <div className="grid gap-3 md:grid-cols-3">
            <input
              className="input font-mono"
              placeholder="entry_id (e.g. recon_agent_system)"
              value={entryId}
              onChange={(e) => setEntryId(e.target.value)}
              required
            />
            <input
              className="input font-mono"
              placeholder="version (e.g. 1.0.1)"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              required
            />
            <input
              className="input"
              placeholder="Display name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>
          <input
            className="input"
            placeholder="Short description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
          <textarea
            className="input h-32 font-mono text-xs"
            placeholder="Immutable content text..."
            value={contentText}
            onChange={(e) => setContentText(e.target.value)}
            required
          />
          <div className="flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => setShowNew(false)}>
              Cancel
            </button>
            <button type="submit" className="btn-primary">
              Save Draft Version
            </button>
          </div>
        </form>
      )}

      <div className="grid gap-4 lg:grid-cols-5">
        <div className="space-y-2 lg:col-span-2">
          {entries.map((item) => {
            const isActive = selected?.id === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelected(item)}
                className={`w-full rounded-xl border p-3.5 text-left transition ${
                  isActive
                    ? "border-cyan-500/60 bg-cyan-500/10"
                    : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-white">{item.name}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                    v{item.version}
                  </span>
                </div>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">{item.entry_id}</p>
                <div className="mt-2 flex flex-wrap gap-1.5 text-[10px]">
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 text-slate-300">
                    {item.trust_level}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 font-medium ${
                      item.status === "reviewed"
                        ? "bg-emerald-500/15 text-emerald-300"
                        : item.status === "disabled"
                          ? "bg-amber-500/15 text-amber-300"
                          : "bg-slate-700 text-slate-200"
                    }`}
                  >
                    {item.status}
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        <div className="lg:col-span-3">
          {selected ? (
            <div className="card p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <FileCode2 className="h-4 w-4 text-cyan-400" />
                    <h3 className="font-semibold text-white">
                      {selected.name} <span className="font-mono text-xs text-slate-400">@{selected.version}</span>
                    </h3>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{selected.description}</p>
                </div>
                {selected.kind !== "tool" && selected.status === "draft" && (
                  <button
                    type="button"
                    className="btn-primary text-xs"
                    onClick={() => handleReview(selected)}
                  >
                    <Shield className="h-3.5 w-3.5" /> Approve Review
                  </button>
                )}
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-[11px] space-y-1">
                <div className="flex items-center justify-between text-slate-400">
                  <span>SHA-256 Content Digest</span>
                  <span className="font-mono text-cyan-300">{selected.content_digest.slice(0, 24)}…</span>
                </div>
                <p className="text-slate-500">{selected.digest_note}</p>
              </div>

              <pre className="max-h-[420px] overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-200 whitespace-pre-wrap">
                {selected.content_text}
              </pre>
            </div>
          ) : (
            <div className="card p-8 text-center text-sm text-slate-500">
              Select a registry entry to inspect its pinned digest and contents.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
