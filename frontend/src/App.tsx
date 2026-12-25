import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  BookOpen,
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
  Plus,
  Radar,
  Settings,
  ShieldAlert,
  Upload,
  Users,
  Workflow,
  Cpu,
  Brain,
  ScrollText,
} from "lucide-react";
import { apiFetch, ApiError, getStoredToken, setStoredToken } from "./api.ts";
import { AuthScreen } from "./components/AuthScreen.tsx";
import { AssessmentWizard } from "./components/AssessmentWizard.tsx";
import { RegistriesView } from "./components/RegistriesView.tsx";
import { ModelSettingsView } from "./components/ModelSettingsView.tsx";
import { MappingView } from "./components/mapping/MappingView.tsx";
import { KnowledgeHubView } from "./components/knowledge/KnowledgeHubView.tsx";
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
import { CommandCenter } from "./components/command/CommandCenter.tsx";
import { AgentRegistry } from "./components/agents/AgentRegistry.tsx";
import { ReconOverview } from "./components/recon/ReconOverview.tsx";
import { Tabs, type TabDef } from "./components/design/ui.tsx";
import { ErrorState, KindBadge, NeedEngagement } from "./components/nethric/kit.tsx";
import type { Engagement, PolicyStatus, Project, ReadyHealth, User } from "./types.ts";

/* Phase 10.6 information architecture: seven workspaces that follow the assessment journey.
 * Every pre-10.6 screen is still reachable as a tab. */
type Workspace = "command" | "recon" | "mapping" | "agents" | "findings" | "knowledge" | "admin";

const TABS = {
  recon: [
    { id: "overview", label: "Intelligence", icon: <Radar className="h-3.5 w-3.5" /> },
    { id: "observations", label: "Observations", icon: <FileSearch className="h-3.5 w-3.5" /> },
    { id: "import", label: "Import Assets", icon: <Upload className="h-3.5 w-3.5" /> },
    { id: "browser", label: "Browser", icon: <Globe className="h-3.5 w-3.5" /> },
  ],
  agents: [
    { id: "workflow", label: "Live Workflow", icon: <Workflow className="h-3.5 w-3.5" /> },
    { id: "registry", label: "Registry", icon: <Bot className="h-3.5 w-3.5" /> },
    { id: "runs", label: "Runs & approvals", icon: <ClipboardList className="h-3.5 w-3.5" /> },
    { id: "testcases", label: "Test cases", icon: <ListChecks className="h-3.5 w-3.5" /> },
  ],
  findings: [
    { id: "findings", label: "Findings", icon: <ShieldAlert className="h-3.5 w-3.5" /> },
    { id: "evidence", label: "Evidence", icon: <FileSearch className="h-3.5 w-3.5" /> },
    { id: "reports", label: "Reports", icon: <FileText className="h-3.5 w-3.5" /> },
  ],
  knowledge: [
    { id: "hub", label: "Documents, search & memory", icon: <Library className="h-3.5 w-3.5" /> },
    { id: "registries", label: "Prompts & skills", icon: <BookOpen className="h-3.5 w-3.5" /> },
  ],
  admin: [
    { id: "models", label: "Models", icon: <Cpu className="h-3.5 w-3.5" /> },
    { id: "settings", label: "Users & policy", icon: <Users className="h-3.5 w-3.5" /> },
    { id: "projects", label: "Projects", icon: <FolderKanban className="h-3.5 w-3.5" /> },
    { id: "audit", label: "Audit log", icon: <ScrollText className="h-3.5 w-3.5" /> },
  ],
} satisfies Partial<Record<Workspace, ReadonlyArray<TabDef<string>>>>;

type TabbedWorkspace = keyof typeof TABS;

const NAV: Array<{ id: Workspace; label: string; icon: React.ReactNode; hint: string }> = [
  { id: "command", label: "Command Center", icon: <LayoutDashboard className="h-4 w-4" />, hint: "Journey, run control, workflow and activity" },
  { id: "recon", label: "Recon", icon: <Radar className="h-4 w-4" />, hint: "Scope, inventory and observations" },
  { id: "mapping", label: "Application Map", icon: <Network className="h-4 w-4" />, hint: "Feature tree, graph and coverage" },
  { id: "agents", label: "Agents", icon: <Bot className="h-4 w-4" />, hint: "Live workflow, registry and runs" },
  { id: "findings", label: "Findings & Reports", icon: <ShieldAlert className="h-4 w-4" />, hint: "Review, evidence and DOCX reports" },
  { id: "knowledge", label: "Knowledge", icon: <Brain className="h-4 w-4" />, hint: "Documents, RAG, prompts, skills, memory" },
  { id: "admin", label: "Admin", icon: <Settings className="h-4 w-4" />, hint: "Models, users, policy, audit" },
];

// Brand mark in the nethricai.com logo colours: cyan → violet → green "N".
const NethricMark: React.FC = () => (
  <svg viewBox="0 0 32 32" className="h-8 w-8" aria-hidden>
    <defs>
      <linearGradient id="nm-n" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stopColor="#00f2fe" />
        <stop offset="50%" stopColor="#8b5cf6" />
        <stop offset="100%" stopColor="#00e5a0" />
      </linearGradient>
    </defs>
    <rect width="32" height="32" rx="8" fill="#0F172A" stroke="#00f2fe" strokeOpacity="0.35" />
    <path d="M9 23V9l14 14V9" fill="none" stroke="url(#nm-n)" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    <circle cx="23" cy="9" r="2.2" fill="#00f2fe" />
  </svg>
);

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [ws, setWs] = useState<Workspace>("command");
  const [tabs, setTabs] = useState<Record<TabbedWorkspace, string>>({
    recon: "overview",
    agents: "workflow",
    findings: "findings",
    knowledge: "hub",
    admin: "models",
  });
  const [wizard, setWizard] = useState(false);
  const [demo, setDemo] = useState(false);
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

  /** Navigate: "workspace" or "workspace:tab"; "new" opens the assessment wizard. */
  const go = useCallback((target: string) => {
    if (target === "new") {
      setWizard(true);
      setWs("command");
      return;
    }
    const [w, t] = target.split(":") as [Workspace, string | undefined];
    setWizard(false);
    setWs(w);
    if (t && w in TABS) setTabs((cur) => ({ ...cur, [w as TabbedWorkspace]: t }));
  }, []);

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
  const tab = (w: TabbedWorkspace) => tabs[w];
  const setTab = (w: TabbedWorkspace) => (t: string) => setTabs((cur) => ({ ...cur, [w]: t }));
  const fullBleed = ws === "agents" && tab("agents") === "workflow" && !wizard;
  const tabBar = (w: TabbedWorkspace) => (
    <Tabs tabs={TABS[w]} value={tab(w)} onChange={setTab(w)} label={`${NAV.find((n) => n.id === w)?.label} sections`} />
  );

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="flex w-56 shrink-0 flex-col border-r border-slate-800 bg-[#090d16] p-3">
        <div className="mb-5 flex items-center gap-2.5 px-2 pt-1">
          <NethricMark />
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">
              Nethric <span className="text-cyan-400">AI</span>
            </div>
            <div className="text-[10px] text-slate-400">Redefining Security with AI</div>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 overflow-y-auto" aria-label="Main">
          {NAV.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => go(item.id)}
              title={item.hint}
              aria-current={ws === item.id && !wizard ? "page" : undefined}
              className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium transition ${
                ws === item.id && !wizard
                  ? "bg-cyan-400/10 text-cyan-300 shadow-[inset_2px_0_0_#00f2fe]"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-100"
              }`}
            >
              {item.icon}
              {item.label}
            </button>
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
        <header className="sticky top-0 z-20 flex flex-wrap items-center gap-2.5 border-b border-slate-800 bg-slate-950/90 px-5 py-2 backdrop-blur">
          <label className="text-[11px] font-medium uppercase tracking-wider text-slate-400" htmlFor="proj">Project</label>
          <select id="proj" className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            value={projectId ?? ""} onChange={(e) => setProjectId(e.target.value || null)}>
            {projects.length === 0 && <option value="">No projects yet</option>}
            {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <label className="text-[11px] font-medium uppercase tracking-wider text-slate-400" htmlFor="eng">Assessment</label>
          <select id="eng" className="max-w-[16rem] rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            value={engagementId ?? ""} onChange={(e) => setEngagementId(e.target.value || null)}>
            {engagements.length === 0 && <option value="">None approved</option>}
            {engagements.map((e) => <option key={e.id} value={e.id}>{e.name} (v{e.version})</option>)}
          </select>
          {project && (
            <button type="button" className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-800" onClick={() => go("new")}>
              <Plus className="h-3.5 w-3.5" /> New assessment
            </button>
          )}
          {engagement?.environment === "isolated_lab" && <KindBadge kind="simulated" text="Isolated lab · simulated target" />}
          <span className="ml-auto flex items-center gap-2 text-[11px]">
            {policy?.kill_switch && <span className="rounded-md border border-rose-400/50 bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-200">KILL SWITCH ENGAGED</span>}
            <span className="flex items-center gap-1.5 text-slate-400">
              <Activity className="h-3.5 w-3.5" /> policy {policy?.policy_version ?? "…"}
            </span>
          </span>
        </header>

        {fullBleed && (
          <>
            <div className="px-5 pt-2">{tabBar("agents")}</div>
            <LiveWorkflowView key={`${projectId}:${engagementId}`} project={project} engagement={engagement} />
          </>
        )}
        <div className={`mx-auto max-w-[96rem] space-y-4 px-5 py-4 ${fullBleed ? "hidden" : ""}`}>
          {error && <ErrorState error={error} onRetry={() => { setError(null); loadProjects().catch(() => {}); }} />}

          {wizard ? (
            project ? (
              <AssessmentWizard project={project} onCancel={() => setWizard(false)}
                onCreated={async () => { await loadProjects(); await loadEngagements(); setWizard(false); setWs("command"); }} />
            ) : <NeedEngagement />
          ) : (
            <>
              {ws === "command" && <CommandCenter project={project} engagement={engagement} policy={policy} demo={demo} onDemo={setDemo} go={go} />}

              {ws === "recon" && (
                <>
                  {tabBar("recon")}
                  {tab("recon") === "overview" && <ReconOverview project={project} engagement={engagement} go={go} />}
                  {tab("recon") === "observations" && <ReconView project={project} engagement={engagement} section="observations" />}
                  {tab("recon") === "import" && <ReconView project={project} engagement={engagement} section="import" />}
                  {tab("recon") === "browser" && <BrowserWorkspaceView project={project} engagement={engagement} />}
                </>
              )}

              {ws === "mapping" && (project && engagement ? <MappingView key={engagement.id} project={project} engagements={ordered} /> : <NeedEngagement />)}

              {ws === "agents" && !fullBleed && (
                <>
                  {tabBar("agents")}
                  {tab("agents") === "registry" && <AgentRegistry project={project} engagement={engagement} isAdmin={user.roles.includes("admin")} />}
                  {tab("agents") === "runs" && <AgentControlView project={project} engagement={engagement} />}
                  {tab("agents") === "testcases" && <TestCasesView />}
                </>
              )}

              {ws === "findings" && (
                <>
                  {tabBar("findings")}
                  {tab("findings") === "findings" && <FindingsView project={project} engagement={engagement} user={user} />}
                  {tab("findings") === "evidence" && <EvidenceView project={project} engagement={engagement} />}
                  {tab("findings") === "reports" && <ReportsView project={project} engagement={engagement} />}
                </>
              )}

              {ws === "knowledge" && (
                <>
                  {tabBar("knowledge")}
                  {tab("knowledge") === "hub" && (project ? <KnowledgeHubView project={project} engagements={ordered} /> : <NeedEngagement />)}
                  {tab("knowledge") === "registries" && <RegistriesView user={user} />}
                </>
              )}

              {ws === "admin" && (
                <>
                  {tabBar("admin")}
                  {tab("admin") === "models" && (
                    <div className="space-y-3">
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 text-[12px] text-slate-300" role="note">
                        A model is used only by the specialist agents an administrator assigns it to (Agents → Registry); every other
                        agent is rule-based. Each call records status, duration and token counts, never prompts or outputs. API keys are
                        stored as secret references and never shown back, logged or placed in URLs, events or reports.
                      </div>
                      {project ? <ModelSettingsView project={project} onChanged={() => loadProjects().catch(() => {})} /> : <NeedEngagement />}
                    </div>
                  )}
                  {tab("admin") === "settings" && (
                    <SettingsView project={project} user={user} policy={policy} onPolicyChanged={loadStatus}
                      onProjectChanged={() => loadProjects().catch(() => {})} showModels={false} />
                  )}
                  {tab("admin") === "projects" && (
                    <ProjectsView projects={projects} selectedId={projectId} onSelect={setProjectId} onChanged={loadProjects} onNewAssessment={() => go("new")} />
                  )}
                  {tab("admin") === "audit" && <AuditView project={project} />}
                </>
              )}
            </>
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
