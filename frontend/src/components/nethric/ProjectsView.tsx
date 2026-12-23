import React, { useState } from "react";
import { Plus } from "lucide-react";
import { apiFetch } from "../../api.ts";
import type { Project } from "../../types.ts";
import { Empty, ErrorState, PageHeader, Pill, errMsg } from "./kit.tsx";

export const ProjectsView: React.FC<{
  projects: Project[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  onChanged: () => Promise<void>;
  onNewAssessment: () => void;
}> = ({ projects, selectedId, onSelect, onChanged, onNewAssessment }) => {
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [external, setExternal] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const created = await apiFetch<Project>("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name: name.trim(), description: desc.trim(), classification: "client_restricted", external_processing_allowed: external }),
      });
      setName("");
      setDesc("");
      setExternal(false);
      await onChanged();
      onSelect(created.id);
    } catch (e2) {
      setErr(errMsg(e2, "Project creation failed"));
    }
  };

  const toggleExternal = async (p: Project) => {
    setErr(null);
    try {
      await apiFetch(`/api/v1/projects/${p.id}`, { method: "PATCH", body: JSON.stringify({ external_processing_allowed: !p.external_processing_allowed }) });
      await onChanged();
    } catch (e) {
      setErr(errMsg(e, "Update failed"));
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Projects"
        subtitle="Each project has its own storage namespace, secrets, models, members and audit scope. External model processing is off unless you allow it."
        actions={<button type="button" className="btn-secondary !py-1.5 text-xs" onClick={onNewAssessment}>New assessment</button>}
      />
      {err && <ErrorState error={err} />}
      <form onSubmit={create} className="card space-y-3 p-5">
        <h2 className="text-sm font-semibold text-white">Create project</h2>
        <div className="grid gap-3 md:grid-cols-2">
          <input className="input" placeholder="Project name" value={name} onChange={(e) => setName(e.target.value)} required aria-label="Project name" />
          <input className="input" placeholder="Description (optional)" value={desc} onChange={(e) => setDesc(e.target.value)} aria-label="Description" />
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={external} onChange={(e) => setExternal(e.target.checked)} />
          Allow external LLM provider processing (default: off)
        </label>
        <button type="submit" className="btn-primary" disabled={!name.trim()}>
          <Plus className="h-4 w-4" /> Create isolated project
        </button>
      </form>
      {projects.length === 0 ? (
        <Empty title="No projects yet" hint="Create a project above to begin." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {projects.map((p) => (
            <div key={p.id} className={`card space-y-3 p-5 ${p.id === selectedId ? "!border-cyan-400/50" : ""}`}>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="font-semibold text-white">{p.name}</h3>
                  <p className="font-mono text-[11px] text-slate-500">{p.namespace}</p>
                </div>
                <Pill>{p.classification}</Pill>
              </div>
              {p.description && <p className="text-xs text-slate-400">{p.description}</p>}
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs">
                <span className="text-slate-400">{p.engagement_count} assessment(s) · {p.model_count} model(s)</span>
                <button type="button" onClick={() => toggleExternal(p)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium ${p.external_processing_allowed ? "bg-amber-500/15 text-amber-300" : "bg-slate-800 text-slate-300"}`}>
                  External LLM: {p.external_processing_allowed ? "allowed" : "blocked"}
                </button>
                <button type="button" className="text-cyan-300 hover:underline" onClick={() => onSelect(p.id)}>
                  {p.id === selectedId ? "Selected" : "Select →"}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
