import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  BookOpen,
  Bot,
  ClipboardList,
  FileSearch,
  FileText,
  FolderKanban,
  Globe,
  LayoutDashboard,
  Library,
  ListChecks,
  LogOut,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  Workflow,
} from "lucide-react";
import { apiFetch, ApiError, getStoredToken, setStoredToken } from "./api.ts";
import { AuthScreen } from "./components/AuthScreen.tsx";
import { AssessmentWizard } from "./components/AssessmentWizard.tsx";
import { RegistriesView } from "./components/RegistriesView.tsx";
import { MappingView } from "./components/mapping/MappingView.tsx";
import { KnowledgeHubView } from "./components/knowledge/KnowledgeHubView.tsx";
import { OverviewView } from "./components/nethric/OverviewView.tsx";
import { ProjectsView } from "./components/nethric/ProjectsView.tsx";
import { ReconView } from "./components/nethric/ReconView.tsx";
import { BrowserWorkspaceView } from "./components/nethric/BrowserWorkspaceView.tsx";
import { TestCasesView } from "./components/nethric/TestCasesView.tsx";
import { AgentControlView } from "./components/nethric/AgentControlView.tsx";
import { LiveWorkflowView } from "./components/workflow/LiveWorkflowView.tsx";
import { FindingsView } from "./components/nethric/FindingsView.tsx";
import { EvidenceView } from "./components/nethric/EvidenceView.tsx";
import { AuditView } from "./components/nethric/AuditView.tsx";
import { ReportsView } from "./components/nethric/ReportsView.tsx";
import { SettingsView } from "./components/nethric/SettingsView.tsx";
import { ErrorState, KindBadge, NeedEngagement } from "./components/nethric/kit.tsx";
import type { Engagement, PolicyStatus, Project, ReadyHealth, User } from "./types.ts";

type View =
  | "overview"
  | "projects"
  | "wizard"
  | "recon"
  | "browser"
  | "mapping"
  | "knowledge"
  | "registries"
  | "testcases"
  | "agents"
  | "workflow"
  | "findings"
  | "evidence"
  | "audit"
  | "reports"
  | "settings";

const NAV: Array<{ group: string; items: Array<{ id: View; label: string; icon: React.ReactNode }> }> = [
  {
    group: "Assess",
    items: [
      { id: "overview", label: "Overview", icon: <LayoutDashboard className="h-4 w-4" /> },
      { id: "projects", label: "Projects", icon: <FolderKanban className="h-4 w-4" /> },
      { id: "recon", label: "Recon", icon: <Radar className="h-4 w-4" /> },
      { id: "browser", label: "Browser Workspace", icon: <Globe className="h-4 w-4" /> },
      { id: "mapping", label: "Application Map", icon: <Network className="h-4 w-4" /> },
    ],
  },
  {
    group: "Plan",
    items: [
      { id: "knowledge", label: "Knowledge Hub", icon: <Library className="h-4 w-4" /> },
      { id: "registries", label: "Prompts & Skills", icon: <BookOpen className="h-4 w-4" /> },
      { id: "testcases", label: "Test Cases", icon: <ListChecks className="h-4 w-4" /> },
      { id: "agents", label: "Agent Control Center", icon: <Bot className="h-4 w-4" /> },
      { id: "workflow", label: "Live Workflow", icon: <Workflow className="h-4 w-4" /> },
    ],
  },
  {
    group: "Review",
    items: [
      { id: "findings", label: "Findings", icon: <ShieldAlert className="h-4 w-4" /> },
      { id: "evidence", label: "Evidence", icon: <FileSearch className="h-4 w-4" /> },
      { id: "audit", label: "Audit", icon: <Activity className="h-4 w-4" /> },
      { id: "reports", label: "Reports", icon: <FileText className="h-4 w-4" /> },
      { id: "settings", label: "Settings", icon: <Settings className="h-4 w-4" /> },
    ],
  },
];

const NethricMark: React.FC = () => (
  <svg viewBox="0 0 32 32" className="h-8 w-8" aria-hidden>
    <rect width="32" height="32" rx="8" fill="#0d0f12" stroke="#00e5a0" strokeOpacity="0.45" />
    <path d="M9 23V9l14 14V9" fill="none" stroke="#00e5a0" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    <circle cx="23" cy="9" r="2.2" fill="#7d5cff" />
  </svg>
);

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [view, setView] = useState<View>("overview");
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState<string | null>(null);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementId, setEngagementId] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyStatus | null>(null);
  const [ready, setReady] = useState<ReadyHealth | null>(null);
  const [readyError, setReadyError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const project = projects.find((p) => p.id === projectId) ?? null;
  const engagement = engagements.find((e) => e.id === engagementId) ?? null;

  const loadStatus = useCallback(async () => {
    try {
      const [p, r] = await Promise.all([
        apiFetch<PolicyStatus>("/api/v1/policy/status"),
        apiFetch<ReadyHealth>("/health/ready"),
      ]);
      setPolicy(p);
      setReady(r);
      setReadyError(null);
    } catch (e) {
      setReadyError(e instanceof ApiError ? e.message : "Backend unreachable");
    }
  }, []);

  useEffect(() => {
    (async () => {
      await loadStatus();
      try {
        setUser(await apiFetch<User>("/api/v1/auth/me"));
      } catch {
        if (getStoredToken()) setStoredToken(null);
        setUser(null);
      }
      setCheckingAuth(false);
    })();
  }, [loadStatus]);

  useEffect(() => {
    if (!user) return;
    const t = window.setInterval(loadStatus, 15000);
    return () => window.clearInterval(t);
  }, [user, loadStatus]);

  const loadProjects = useCallback(async () => {
    if (!user) return;
    const rows = await apiFetch<Project[]>("/api/v1/projects");
    setProjects(rows);
    setProjectId((prev) => (prev && rows.some((r) => r.id === prev) ? prev : rows[0]?.id ?? null));
  }, [user]);

  const loadEngagements = useCallback(async () => {
    if (!user || !projectId) {
      setEngagements([]);
      return;
    }
    const rows = await apiFetch<Engagement[]>(`/api/v1/projects/${projectId}/engagements`);
    setEngagements(rows);
    setEngagementId((prev) => (prev && rows.some((r) => r.id === prev) ? prev : rows[rows.length - 1]?.id ?? null));
  }, [user, projectId]);

  useEffect(() => {
    loadProjects().catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load projects"));
  }, [loadProjects]);
  useEffect(() => {
    loadEngagements().catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load assessments"));
  }, [loadEngagements]);

  const logout = async () => {
    await apiFetch("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
    setStoredToken(null);
    setUser(null);
  };

  if (checkingAuth) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400" role="status">
        Connecting to Nethric AI…
      </div>
    );
  }
  if (!user) return <AuthScreen onAuthenticated={setUser} />;

  const ordered = engagement ? [engagement, ...engagements.filter((e) => e.id !== engagement.id)] : engagements;

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="flex w-60 shrink-0 flex-col border-r border-slate-800 bg-[#060709] p-3">
        <div className="mb-5 flex items-center gap-2.5 px-2 pt-1">
          <NethricMark />
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">
              Nethric <span className="text-cyan-400">AI</span>
            </div>
            <div className="text-[10px] text-slate-400">Policy-governed assessment</div>
          </div>
        </div>
        <nav className="flex-1 space-y-4 overflow-y-auto" aria-label="Main">
          {NAV.map((g) => (
            <div key={g.group}>
              <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{g.group}</div>
              {g.items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setView(item.id)}
                  aria-current={view === item.id ? "page" : undefined}
                  className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-1.5 text-[13px] font-medium transition ${
                    view === item.id
                      ? "bg-cyan-400/10 text-cyan-300 shadow-[inset_2px_0_0_#00e5a0]"
                      : "text-slate-400 hover:bg-slate-900 hover:text-slate-100"
                  }`}
                >
                  {item.icon}
                  {item.label}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="mt-3 space-y-3 border-t border-slate-800 pt-3">
          <div className="space-y-1 rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 text-[11px]">
            <StatusRow label="Backend" value={readyError ? "unreachable" : ready?.status ?? "…"} good={!readyError && ready?.status === "ready"} />
            <StatusRow label="Audit chain" value={ready?.audit_chain ?? "…"} good={ready?.audit_chain === "ok"} />
            <StatusRow label="Workers" value={policy?.workers_enabled ? "enabled" : "disabled"} />
            <StatusRow label="Active validation" value={policy?.active_validation_enabled ? "ON" : "off"} good={!policy?.active_validation_enabled} />
          </div>
          <div className="flex items-center justify-between px-1">
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-white">{user.display_name}</div>
              <div className="truncate text-[10px] text-slate-400">{user.roles.join(", ")}</div>
            </div>
            <button type="button" onClick={logout} className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100" title="Sign out" aria-label="Sign out">
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      <main className="min-w-0 flex-1 overflow-y-auto">
        <header className="sticky top-0 z-10 flex flex-wrap items-center gap-3 border-b border-slate-800 bg-slate-950/90 px-6 py-2.5 backdrop-blur">
          <label className="text-[11px] font-medium uppercase tracking-wider text-slate-400" htmlFor="proj">Project</label>
          <select id="proj" className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            value={projectId ?? ""} onChange={(e) => setProjectId(e.target.value || null)}>
            {projects.length === 0 && <option value="">No projects yet</option>}
            {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <label className="text-[11px] font-medium uppercase tracking-wider text-slate-400" htmlFor="eng">Assessment</label>
          <select id="eng" className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            value={engagementId ?? ""} onChange={(e) => setEngagementId(e.target.value || null)}>
            {engagements.length === 0 && <option value="">None approved</option>}
            {engagements.map((e) => <option key={e.id} value={e.id}>{e.name} (v{e.version})</option>)}
          </select>
          {engagement?.environment === "isolated_lab" && <KindBadge kind="simulated" text="Isolated lab · simulated target" />}
          <span className="ml-auto flex items-center gap-2 text-[11px]">
            {policy?.kill_switch && <span className="rounded-md border border-rose-400/50 bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-200">KILL SWITCH ENGAGED</span>}
            <span className="flex items-center gap-1.5 text-slate-400">
              <ClipboardList className="h-3.5 w-3.5" /> policy {policy?.policy_version ?? "…"}
            </span>
          </span>
        </header>

        {view === "workflow" && <LiveWorkflowView key={`${projectId}:${engagementId}`} project={project} engagement={engagement} />}
        <div className={`mx-auto max-w-7xl space-y-6 p-6 ${view === "workflow" ? "hidden" : ""}`}>
          {error && <ErrorState error={error} onRetry={() => { setError(null); loadProjects().catch(() => {}); }} />}

          {view === "overview" && <OverviewView project={project} engagement={engagement} policy={policy} ready={ready} readyError={readyError} go={(v) => setView(v as View)} />}
          {view === "projects" && (
            <ProjectsView projects={projects} selectedId={projectId} onSelect={setProjectId} onChanged={loadProjects} onNewAssessment={() => setView("wizard")} />
          )}
          {view === "wizard" &&
            (project ? (
              <AssessmentWizard project={project} onCancel={() => setView("overview")}
                onCreated={async () => { await loadProjects(); await loadEngagements(); setView("overview"); }} />
            ) : (
              <NeedEngagement />
            ))}
          {view === "recon" && <ReconView project={project} engagement={engagement} />}
          {view === "browser" && <BrowserWorkspaceView project={project} engagement={engagement} />}
          {view === "mapping" && (project && engagement ? <MappingView key={engagement.id} project={project} engagements={ordered} /> : <NeedEngagement />)}
          {view === "knowledge" && (project ? <KnowledgeHubView project={project} engagements={ordered} /> : <NeedEngagement />)}
          {view === "registries" && <RegistriesView user={user} />}
          {view === "testcases" && <TestCasesView />}
          {view === "agents" && <AgentControlView project={project} engagement={engagement} />}
          {view === "findings" && <FindingsView project={project} engagement={engagement} user={user} />}
          {view === "evidence" && <EvidenceView project={project} engagement={engagement} />}
          {view === "audit" && <AuditView project={project} />}
          {view === "reports" && <ReportsView project={project} engagement={engagement} />}
          {view === "settings" && (
            <SettingsView project={project} user={user} policy={policy} onPolicyChanged={loadStatus}
              onProjectChanged={() => loadProjects().catch(() => {})} />
          )}
        </div>
      </main>
    </div>
  );
}

const StatusRow: React.FC<{ label: string; value: string; good?: boolean }> = ({ label, value, good }) => (
  <div className="flex items-center justify-between text-slate-400">
    <span>{label}</span>
    <span className={`font-mono ${good === undefined ? "text-violet-300" : good ? "text-cyan-300" : "text-rose-300"}`}>{value}</span>
  </div>
);
