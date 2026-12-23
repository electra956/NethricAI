import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  BookOpen,
  Cpu,
  FolderKanban,
  LayoutDashboard,
  Library,
  LogOut,
  Network,
  Plus,
  ShieldCheck,
  ShieldOff,
  Wand2,
} from "lucide-react";
import { apiFetch, ApiError, getStoredToken, setStoredToken } from "./api.ts";
import { AuthScreen } from "./components/AuthScreen.tsx";
import { AssessmentWizard } from "./components/AssessmentWizard.tsx";
import { ModelSettingsView } from "./components/ModelSettingsView.tsx";
import { RegistriesView } from "./components/RegistriesView.tsx";
import { EventsAuditView } from "./components/EventsAuditView.tsx";
import { MappingView } from "./components/mapping/MappingView.tsx";
import { KnowledgeHubView } from "./components/knowledge/KnowledgeHubView.tsx";
import type {
  Engagement,
  PolicyStatus,
  Project,
  ReadyHealth,
  TaskEventItem,
  TaskItem,
  User,
} from "./types.ts";

type View =
  | "overview"
  | "projects"
  | "wizard"
  | "mapping"
  | "knowledge"
  | "models"
  | "registries"
  | "events";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [view, setView] = useState<View>("overview");
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [events, setEvents] = useState<TaskEventItem[]>([]);
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [policy, setPolicy] = useState<PolicyStatus | null>(null);
  const [ready, setReady] = useState<ReadyHealth | null>(null);
  const [newProjectName, setNewProjectName] = useState("");
  const [newProjectDesc, setNewProjectDesc] = useState("");
  const [newExternalAllowed, setNewExternalAllowed] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selectedProject = projects.find((p) => p.id === selectedProjectId) ?? null;

  useEffect(() => {
    const init = async () => {
      try {
        const [pStat, rStat] = await Promise.all([
          apiFetch<PolicyStatus>("/api/v1/policy/status"),
          apiFetch<ReadyHealth>("/health/ready"),
        ]);
        setPolicy(pStat);
        setReady(rStat);
      } catch {
        // surface below on authenticated views
      }
      if (!getStoredToken()) {
        try {
          const me = await apiFetch<User>("/api/v1/auth/me");
          setUser(me);
        } catch {
          setUser(null);
        }
      } else {
        try {
          const me = await apiFetch<User>("/api/v1/auth/me");
          setUser(me);
        } catch {
          setStoredToken(null);
          setUser(null);
        }
      }
      setCheckingAuth(false);
    };
    init();
  }, []);

  const loadProjects = useCallback(async () => {
    if (!user) return;
    const rows = await apiFetch<Project[]>("/api/v1/projects");
    setProjects(rows);
    setSelectedProjectId((prev) => (prev && rows.some((r) => r.id === prev) ? prev : rows[0]?.id ?? null));
  }, [user]);

  const loadProjectDetails = useCallback(async () => {
    if (!user || !selectedProjectId) {
      setEngagements([]);
      setEvents([]);
      setTasks([]);
      return;
    }
    const [engs, evts, tsks] = await Promise.all([
      apiFetch<Engagement[]>(`/api/v1/projects/${selectedProjectId}/engagements`),
      apiFetch<TaskEventItem[]>(`/api/v1/projects/${selectedProjectId}/events`),
      apiFetch<TaskItem[]>(`/api/v1/projects/${selectedProjectId}/tasks`),
    ]);
    setEngagements(engs);
    setEvents(evts);
    setTasks(tsks);
  }, [user, selectedProjectId]);

  useEffect(() => {
    loadProjects().catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load projects"));
  }, [loadProjects]);

  useEffect(() => {
    loadProjectDetails().catch(() => {});
  }, [loadProjectDetails]);

  // Lightweight polling for backend-driven task/status events while viewing a project.
  useEffect(() => {
    if (!user || !selectedProjectId) return;
    const timer = window.setInterval(() => {
      loadProjectDetails().catch(() => {});
    }, 6000);
    return () => window.clearInterval(timer);
  }, [user, selectedProjectId, loadProjectDetails]);

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    setError(null);
    try {
      const created = await apiFetch<Project>("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({
          name: newProjectName.trim(),
          description: newProjectDesc.trim(),
          classification: "client_restricted",
          external_processing_allowed: newExternalAllowed,
        }),
      });
      setNewProjectName("");
      setNewProjectDesc("");
      setNewExternalAllowed(false);
      await loadProjects();
      setSelectedProjectId(created.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Project creation failed");
    }
  };

  const toggleProjectExternal = async (project: Project) => {
    setError(null);
    try {
      await apiFetch<Project>(`/api/v1/projects/${project.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          external_processing_allowed: !project.external_processing_allowed,
        }),
      });
      await loadProjects();
      await loadProjectDetails();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Update failed");
    }
  };

  const handleLogout = async () => {
    await apiFetch("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
    setStoredToken(null);
    setUser(null);
  };

  if (checkingAuth) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Loading secassess platform...
      </div>
    );
  }

  if (!user) {
    return <AuthScreen onAuthenticated={setUser} />;
  }

  const navItems: Array<{ id: View; label: string; icon: React.ReactNode }> = [
    { id: "overview", label: "Overview", icon: <LayoutDashboard className="h-4 w-4" /> },
    { id: "projects", label: "Projects", icon: <FolderKanban className="h-4 w-4" /> },
    { id: "wizard", label: "New Assessment", icon: <Wand2 className="h-4 w-4" /> },
    { id: "mapping", label: "Mapping & Coverage", icon: <Network className="h-4 w-4" /> },
    { id: "knowledge", label: "Knowledge Hub", icon: <Library className="h-4 w-4" /> },
    { id: "models", label: "Model Settings", icon: <Cpu className="h-4 w-4" /> },
    { id: "registries", label: "Registries", icon: <BookOpen className="h-4 w-4" /> },
    { id: "events", label: "Events & Audit", icon: <Activity className="h-4 w-4" /> },
  ];

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800/90 bg-slate-950/90 p-4">
        <div className="mb-6 flex items-center gap-2.5 px-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">secassess</div>
            <div className="text-[10px] text-slate-500">Phase 5 · Knowledge &amp; Memory</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setView(item.id)}
              className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition ${
                view === item.id
                  ? "bg-cyan-500/10 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-100"
              }`}
            >
              {item.icon}
              {item.label}
            </button>
          ))}
        </nav>

        <div className="mt-4 space-y-3 border-t border-slate-800/90 pt-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 text-[11px] space-y-1">
            <div className="flex items-center justify-between text-slate-400">
              <span>Workers</span>
              <span className="font-mono text-amber-300">
                {policy?.workers_enabled ? "enabled" : "disabled"}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-400">
              <span>Active Validation</span>
              <span className="font-mono text-emerald-300">
                {policy?.active_validation_enabled ? "on" : "off"}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-400">
              <span>Audit Chain</span>
              <span className="font-mono text-emerald-300">{ready?.audit_chain ?? "ok"}</span>
            </div>
          </div>

          <div className="flex items-center justify-between px-1">
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-white">{user.display_name}</div>
              <div className="truncate text-[10px] text-slate-500">{user.roles.join(", ")}</div>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="rounded-lg p-1.5 text-slate-500 transition hover:bg-slate-800 hover:text-slate-200"
              title="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto">
        <header className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/90 px-6 py-3 backdrop-blur-sm">
          <div className="flex items-center gap-3">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500">
              Project
            </span>
            <select
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              value={selectedProjectId ?? ""}
              onChange={(e) => setSelectedProjectId(e.target.value || null)}
            >
              {projects.length === 0 && <option value="">No projects yet</option>}
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            {selectedProject && (
              <span className="hidden rounded-full border border-slate-800 bg-slate-900 px-2.5 py-0.5 font-mono text-[10px] text-slate-400 md:inline">
                {selectedProject.namespace}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 text-[11px]">
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-amber-200">
              <ShieldOff className="h-3 w-3" /> Workers Disabled
            </span>
          </div>
        </header>

        <div className="mx-auto max-w-6xl p-6 space-y-6">
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}

          {view === "overview" && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-semibold text-white">Security Workbench Overview</h1>
                <p className="text-sm text-slate-400">
                  Manage isolated projects, pinned assessment scopes, LLM providers, and versioned
                  registries.
                </p>
              </div>

              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div className="card p-4">
                  <div className="text-xs text-slate-400">Projects</div>
                  <div className="mt-1 text-2xl font-semibold text-white">{projects.length}</div>
                </div>
                <div className="card p-4">
                  <div className="text-xs text-slate-400">Assessments (Selected)</div>
                  <div className="mt-1 text-2xl font-semibold text-white">{engagements.length}</div>
                </div>
                <div className="card p-4">
                  <div className="text-xs text-slate-400">Models Configured</div>
                  <div className="mt-1 text-2xl font-semibold text-white">
                    {selectedProject?.model_count ?? 0}
                  </div>
                </div>
                <div className="card p-4">
                  <div className="text-xs text-slate-400">Status Events</div>
                  <div className="mt-1 text-2xl font-semibold text-white">{events.length}</div>
                </div>
              </div>

              {selectedProject ? (
                <div className="grid gap-5 lg:grid-cols-2">
                  <div className="card p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <h3 className="text-sm font-semibold text-white">Configured Assessments</h3>
                      <button
                        type="button"
                        className="text-xs text-cyan-400 hover:text-cyan-300"
                        onClick={() => setView("wizard")}
                      >
                        + New Assessment
                      </button>
                    </div>
                    {engagements.length === 0 ? (
                      <p className="text-xs text-slate-500">
                        No assessments configured yet. Launch the New Assessment wizard to pin a
                        scope.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {engagements.map((eng) => (
                          <div
                            key={`${eng.id}@${eng.version}`}
                            className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1"
                          >
                            <div className="flex items-center justify-between">
                              <span className="font-medium text-white">{eng.name}</span>
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                                {eng.status}
                              </span>
                            </div>
                            <p className="font-mono text-[11px] text-cyan-300">{eng.target_url}</p>
                            <p className="text-[10px] text-slate-500">
                              Ref: {eng.authorization_reference} · Digest{" "}
                              <span className="font-mono">{eng.pinned_digest.slice(0, 12)}…</span>
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="card p-5 space-y-3">
                    <h3 className="text-sm font-semibold text-white">Recent Backend Events</h3>
                    {events.length === 0 ? (
                      <p className="text-xs text-slate-500">No events recorded yet.</p>
                    ) : (
                      <div className="space-y-2">
                        {[...events]
                          .reverse()
                          .slice(0, 6)
                          .map((ev) => (
                            <div
                              key={ev.event_id}
                              className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5 text-xs"
                            >
                              <div className="flex items-center justify-between">
                                <span className="font-mono text-cyan-300">{ev.event_type}</span>
                                <span className="text-[10px] text-slate-500">{ev.status}</span>
                              </div>
                              <p className="mt-0.5 text-slate-300">{ev.message}</p>
                            </div>
                          ))}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="card p-8 text-center space-y-3">
                  <FolderKanban className="mx-auto h-8 w-8 text-slate-600" />
                  <p className="text-sm text-slate-300">Create your first isolated project to begin.</p>
                  <button type="button" className="btn-primary" onClick={() => setView("projects")}>
                    Go to Projects
                  </button>
                </div>
              )}
            </div>
          )}

          {view === "projects" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-xl font-semibold text-white">Projects &amp; Isolation</h2>
                <p className="text-sm text-slate-400">
                  Each project maintains its own storage namespace, secrets, models, and RBAC.
                </p>
              </div>

              <form onSubmit={handleCreateProject} className="card p-5 space-y-4">
                <h3 className="text-sm font-semibold text-white">Create Project</h3>
                <div className="grid gap-3 md:grid-cols-2">
                  <input
                    className="input"
                    placeholder="Project name"
                    value={newProjectName}
                    onChange={(e) => setNewProjectName(e.target.value)}
                    required
                  />
                  <input
                    className="input"
                    placeholder="Description (optional)"
                    value={newProjectDesc}
                    onChange={(e) => setNewProjectDesc(e.target.value)}
                  />
                </div>
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={newExternalAllowed}
                    onChange={(e) => setNewExternalAllowed(e.target.checked)}
                  />
                  Allow external LLM provider processing (default-deny: off)
                </label>
                <button type="submit" className="btn-primary">
                  <Plus className="h-4 w-4" /> Create Isolated Project
                </button>
              </form>

              <div className="grid gap-4 md:grid-cols-2">
                {projects.map((p) => (
                  <div key={p.id} className="card p-5 space-y-3">
                    <div className="flex items-start justify-between">
                      <div>
                        <h3 className="font-semibold text-white">{p.name}</h3>
                        <p className="font-mono text-[11px] text-slate-500">{p.namespace}</p>
                      </div>
                      <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                        {p.classification}
                      </span>
                    </div>
                    {p.description && <p className="text-xs text-slate-400">{p.description}</p>}
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs">
                      <button
                        type="button"
                        onClick={() => toggleProjectExternal(p)}
                        className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                          p.external_processing_allowed
                            ? "bg-amber-500/15 text-amber-300"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        External LLM: {p.external_processing_allowed ? "Allowed" : "Blocked"}
                      </button>
                      <button
                        type="button"
                        className="text-cyan-400 hover:text-cyan-300"
                        onClick={() => {
                          setSelectedProjectId(p.id);
                          setView("overview");
                        }}
                      >
                        Open →
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {view === "wizard" && selectedProject && (
            <AssessmentWizard
              project={selectedProject}
              onCancel={() => setView("overview")}
              onCreated={async () => {
                await loadProjects();
                await loadProjectDetails();
                setView("overview");
              }}
            />
          )}

          {view === "wizard" && !selectedProject && (
            <div className="card p-8 text-center text-sm text-slate-400">
              Create or select a project before configuring an assessment.
            </div>
          )}

          {view === "models" && selectedProject && (
            <ModelSettingsView
              project={selectedProject}
              onChanged={() => {
                loadProjects().catch(() => {});
                loadProjectDetails().catch(() => {});
              }}
            />
          )}

          {view === "models" && !selectedProject && (
            <div className="card p-8 text-center text-sm text-slate-400">
              Create or select a project before configuring model providers.
            </div>
          )}

          {view === "mapping" && selectedProject && (
            <MappingView project={selectedProject} engagements={engagements} />
          )}

          {view === "mapping" && !selectedProject && (
            <div className="card p-8 text-center text-sm text-slate-400">
              Create or select a project to view its application map and coverage.
            </div>
          )}

          {view === "knowledge" && selectedProject && (
            <KnowledgeHubView project={selectedProject} engagements={engagements} />
          )}

          {view === "knowledge" && !selectedProject && (
            <div className="card p-8 text-center text-sm text-slate-400">
              Create or select a project to use the Knowledge Hub.
            </div>
          )}

          {view === "registries" && <RegistriesView user={user} />}

          {view === "events" && selectedProject && (
            <EventsAuditView
              project={selectedProject}
              events={events}
              tasks={tasks}
              onRefresh={() => loadProjectDetails().catch(() => {})}
            />
          )}

          {view === "events" && !selectedProject && (
            <div className="card p-8 text-center text-sm text-slate-400">
              Create or select a project to inspect events and audit logs.
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
