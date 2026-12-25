# Command Center and UI redesign (Phase 10.6)

Phase 10.6 turns the dashboard from a set of separate forms into one assessment journey: a
Command Center home, seven workspaces and a labelled management demo. It is a
**frontend-only** change. No backend route, contract or migration was added, and every
control (policy, approvals, budgets, kill switch, isolated-lab limits) is unchanged.

Decision record: ADR-064. Acceptance: `docs/acceptance/phase-10.6.md`.
Screenshots: `docs/demo/command-center/`.

## 1. Repository audit (before implementation)

Every area in the brief already had a working screen backed by real routes:

| Brief section | Existing screen | Backed by |
|---|---|---|
| Command Center | `OverviewView`, `AssessmentWizard` | `/engagements/{id}/overview`, `POST /engagements` |
| Live workflow and feed | `workflow/LiveWorkflowView` (Phase 10.5) | `/workflow/{architecture,state,events,stream}` |
| Recon | `ReconView`, `BrowserWorkspaceView` | `/recon/{imports,observations,modules}`, `/browser/*` |
| Application map | `mapping/*` | `/mapping/{features,graph,corrections}`, `/coverage` |
| Agent control | `AgentControlView` | `/orchestrator/runs*` |
| LLM configuration | `ModelSettingsView` | `/models/providers`, `/projects/{id}/models*` |
| Knowledge hub | `KnowledgeHubView`, `RegistriesView` | `/knowledge/*`, `/registries/*`, `/memory*` |
| Findings and reports | `FindingsView`, `EvidenceView`, `ReportsView`, `AuditView` | `/findings*`, `/evidence`, `/reports*` (DOCX), `/audit` |

So the phase is a redesign and consolidation. The gaps between the brief and the backend
are listed in §6 and are shown in the UI rather than hidden.

## 2. Information architecture

16 sidebar entries became 7 workspaces. Every earlier screen is still reachable as a tab.

| Workspace | Tabs |
|---|---|
| **Command Center** | (single page) |
| **Recon** | Intelligence (new) · Observations · Import Assets · Browser |
| **Application Map** | Graph · Coverage (unchanged) |
| **Agents** | Live Workflow · Registry (new) · Runs & approvals · Test cases |
| **Findings & Reports** | Findings · Evidence · Reports |
| **Knowledge** | Documents, search & memory · Prompts & skills |
| **Admin** | Models · Users & policy · Projects · Audit log |

The project and assessment selectors and a **New assessment** button sit in the top bar.

## 3. Command Center

- **Journey strip.** Nine steps: Target → Scope & policy → Recon → Feature map →
  Orchestrator → Specialist review → Verification → Audit & review → Report.
  - Each step's state (done, running, waiting, blocked, not started) comes from recorded
    data only: the engagement overview counts, plus live node status for running and waiting.
  - A step with no data shows "not started"; no percentages are estimated.
- **Agent workflow.** A compact, read-only React Flow diagram: pipeline, a specialist grid
  and the verification chain.
  - It uses the Phase 10.5 reducer and edge rules, so edges animate only on recorded
    transitions.
  - Branch and merge edges appear only while data is moving, to keep the grid readable.
  - Clicking a node opens the agent detail drawer.
- **Run control:**
  - **Start orchestrator run** takes an approved inventory source.
  - **Pause**, **Resume** and **Stop** act on the latest run and are enabled only in states
    where the backend accepts them.
  - An "Approval needed" link appears when the run waits for a human.
  - A link leads to browser credentials (authentication configuration).
- **Methodology.** Specialist review domains (11 checkboxes) that start a review wave
  (`POST /reviews/waves` with `domains`).
- **KPIs:** observations, features, coverage (with its definition), candidates, confirmed
  findings and evidence items.
- **Findings by severity.** Confirmed (solid) and unverified candidates (faded, proposed
  severity) are shown separately.
- **Approved scope:** target, included and excluded rules, authorization reference,
  categories and digest. The SHA-256 digest is labelled as byte integrity only.
- **Models.** Configured providers and their last connection test, with the note that agents
  do not invoke models.
- **Live activity feed.** Filters by agent, level, event type and time window.
  - Knowledge-retrieval audit rows (most of the volume) are hidden by default, with a count
    and a one-click reveal.

### Data flow

- **Live data** comes from the stream that the Live Workflow view uses (history plus SSE).
- **Counts** (overview, findings, runs, models) are re-fetched when the relevant nodes
  record new events.
  - The refresh is **single-flight**: at most one request is in flight and one is queued.
  - One trailing refresh runs 1.2 s after the last event.
  - Responses therefore cannot apply out of order, and an event burst cannot starve updates.
  - The browser test caught both defects during this phase; both are fixed.

## 4. Management demo

**Management demo** in the Command Center header replays a **recorded real run**:

- **Source:** `frontend/public/demo/recorded-lab-run.json` (436 KB, loaded only when the demo
  opens). It contains 861 events exported from the Phase 10.5 demo-lab backend: the real
  pipeline run against the bundled simulated target `secassess.labs.demo_fixture`, plus that
  backend's architecture, overview and findings summary.
  - The architecture was captured with the demo's capabilities enabled, matching the
    recorded run.
- **Labelling:** a permanent **SIMULATED DEMO** banner, with the recording time, the backend
  commit and a note.
- **No backend calls:** the replay uses a plain static-file fetch and makes no API calls. The
  browser test recorded zero non-GET requests during the demo.
- **Playback:** timers only pace recorded events, through the same reducer as live mode.
  Long idle gaps are capped at 0.9 s, so a full replay takes about 38 s at 1×. Controls: play
  or pause, restart, skip to end, and speed 0.5–4×.
- **Hygiene:** the fixture was scanned for credentials, tokens and cookies before commit
  (none; events are redacted at the source).

## 5. Other workspaces

- **Recon › Intelligence:**
  - KPIs: observations, in scope, denied, endpoints, forms with password fields, hosts;
  - target and scope;
  - recon capabilities with their real status, including active scanning **not implemented**;
  - technologies, provenance by capability, and observation counts per recon module.
- **Recon › Import Assets.** The existing import form, unchanged.
- **Application Map.** Inferred features and relations now read **"inferred · hypothesis"**,
  with a tooltip saying they need verification.
- **Agents › Registry.** All 30 catalog components with:
  - maturity, capability state, model connection and "Evidence gaps only" badges;
  - prompt and SKILL.md bindings from the reviewed agent definitions (orchestrator, recon,
    evidence reviewer); others show "Not bound";
  - tools, permissions (cannot approve, no direct execution), execution count and last
    result.

  A table maps the brief's agent names to registered agents (§6). The registry is
  read-only, because the backend has no per-agent configuration endpoint.
- **Admin › Models.** The existing model settings, under a note: providers are used for
  connection tests only, token consumption is not recorded, and keys are never shown back.
- **Assessment wizard.** URL and authorization-reference problems are shown on the step where
  they happen, with a suggested fix (`Crypto.com` → `https://Crypto.com`).
  - Next and Save stay disabled until they are fixed. The backend still validates
    everything.

## 6. Missing backend functionality (reported, not faked)

| Brief asks for | Backend reality | UI treatment |
|---|---|---|
| Agents that call an LLM; per-agent model choice | Phase 11.1: specialists can use an assigned model (`docs/LLM_INTELLIGENCE.md`); other agents are rule-based | Model state and admin assignment per specialist in Agents › Registry |
| XSS Review and SQL Injection Review agents | No separate agents: XSS checks are in Client-side Input; SQLi is in Server-side Input (evidence gaps only) | Shown as **categories** of those agents |
| Server-side, file handling, business logic, AI agents | Evidence-gap reviewers that never propose findings | "Evidence gaps only" badge |
| Per-agent enable/disable, prompt binding | Capabilities are enabled by an admin; prompt bindings exist for 3 agent definitions | Read-only state; "Not bound" elsewhere |
| Token consumption | Phase 11.1: recorded per model call and per configuration | Tokens used per agent (Registry) and per configuration (Admin › Models) |
| Severity filter on the feed | Workflow events carry no severity | Filter by **level** derived from status, labelled as such |
| Agent "scheduled" events | No queued/scheduled event exists | "Agent scheduled" maps to review-wave and plan events |
| Execution history per agent | No per-agent endpoint | Derived from the agent's own workflow events |

## 7. Components and API dependencies

| File | Purpose | API |
|---|---|---|
| `App.tsx` | Shell: 7 workspaces, tabs, navigation (`go("workspace:tab")`) | `/policy/status`, `/health/ready`, `/auth/me`, `/projects`, `/engagements` |
| `components/command/CommandCenter.tsx` | Command Center, run control, demo bar | `/overview`, `/findings`, `/orchestrator/runs` (GET, POST, pause, resume, cancel), `/reviews/waves`, `/projects/{id}/models` |
| `components/command/WorkflowMini.tsx` | Compact workflow diagram | (state from `useWorkflowSource`) |
| `components/command/journey.ts` | Pure journey-step derivation | n/a |
| `components/workflow/useWorkflowSource.ts` | Live (history + SSE) or demo source | `/workflow/{architecture,events,stream}`, static `/demo/recorded-lab-run.json` |
| `components/workflow/demo.ts` | Fixture type guard, replay schedule | n/a |
| `components/workflow/feed.ts` | Event categories, levels, filters | n/a |
| `components/workflow/ActivityFeed.tsx` | Filterable feed | n/a |
| `components/agents/AgentRegistry.tsx` | Registry tab | `/workflow/architecture`, `/workflow/events`, `/registries/agent` |
| `components/agents/AgentDetail.tsx` | Agent detail (drawer) | n/a |
| `components/agents/categories.ts` | Brief name → registered agent mapping | n/a |
| `components/recon/ReconOverview.tsx` | Recon › Intelligence | `/recon/modules`, `/workflow/architecture`, `/recon/observations` |
| `components/design/ui.tsx` | Chip, StatusBadge, MaturityBadge, Tabs, Drawer, Card, Kpi | n/a |
| `components/wizardValidation.ts` | Per-step wizard checks | n/a |

## 8. Design system

- **Tokens (brand site palette, from `https://nethricai.com/` `css/styles.css`):**
  background `#030712`, surfaces `#090D16` / `#0F172A` / `#1E293B`, text `#F8FAFC` and
  `#94A3B8`, primary accent cyan `#00F2FE`, green `#00E5A0`, violet `#8B5CF6`, critical
  `#F43F5E`, warning `#EAB308`. Primary buttons use the site's cyan → green gradient with
  `#04120D` text. The cyan accent is mapped onto Tailwind's `cyan` scale; slate 900/800/700
  are Tailwind's defaults, which equal the site's values. The site's Plus Jakarta Sans is
  used when installed locally; no web font is downloaded.
- **Status colours:**

  | Colour | Statuses |
  |---|---|
  | Green | Completed |
  | **Purple** `#8B5CF6` | Running (planning, executing); was cyan in Phase 10.5 |
  | **Blue** | Queued, ready |
  | Amber `#EAB308` | Awaiting approval |
  | Red `#F43F5E` | Failed, denied, **blocked**; blocked was amber in Phase 10.5 |
  | Gray | Idle, disabled, unavailable, skipped, cancelled |

  The experimental maturity badge uses cyan `#06B6D4` so it never reads as a status. Every status
  keeps its icon and text label.
- **Density:** 11–13 px text in tables and feeds, 12–16 px card padding, no hero sections.

## 9. Known limitations

- The demo is a recording of one lab run. It does not show model inference, which no agent
  performs.
- The compact workflow shows no support components or feedback loops; use Agents › Live
  Workflow for those.
- The feed renders the newest 300 matching rows.
- The registry's "Last result" column truncates long labels (full text in the tooltip).
- The sidebar is still fixed-width; phone layouts are cramped (as in Phase 10.5).
- The JavaScript bundle is about 607 kB minified (Vite still warns about chunks over 500 kB, as before this phase).
- Not exercised on the WSL production deployment, which has no engagement.
