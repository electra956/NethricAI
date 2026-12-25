<div align="center">

<img src="docs/assets/nethric-mark.svg" alt="Nethric AI logo" width="96" height="96">

# Nethric AI

**Redefining Security with AI.**

An application-aware, evidence-driven, multi-agent assessment platform for **authorized**
web application, API and AI application security reviews. Agents propose; a
deterministic governance engine decides; humans confirm.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-00F2FE?style=flat-square&labelColor=030712)](LICENSE)
[![Python 3.12 (backend) · 3.10+ (CLI)](https://img.shields.io/badge/python-3.12%20backend%20%C2%B7%203.10%2B%20CLI-8B5CF6?style=flat-square&labelColor=030712)](backend/pyproject.toml)
[![Docker Compose](https://img.shields.io/badge/deploy-Docker%20Compose-00F2FE?style=flat-square&labelColor=030712)](cli/src/nethric_ai/assets/compose.yml)
[![Status: release candidate 0.10.0rc1, unpublished](https://img.shields.io/badge/status-0.10.0rc1%20(unpublished)-8B5CF6?style=flat-square&labelColor=030712)](docs/release-readiness.md)
[![CI](https://github.com/electra956/NethricAI/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

</div>

> **Status: release candidate 0.10.0rc1.** It is **not** published to PyPI or GHCR, and it
> is **not** production-ready for client engagements. An independent security review and
> other blockers are open; see [Release readiness](docs/release-readiness.md). CI runs on
> every push to `main`; all 12 jobs passed on commit `3c22c8f` (2026-12-25).

---

## Contents

- [Overview](#overview)
- [Features](#features)
- [System architecture](#system-architecture)
- [Agent architecture](#agent-architecture)
- [Assessment workflow](#assessment-workflow)
- [Technology stack](#technology-stack)
- [System requirements](#system-requirements)
- [Installation](#installation)
- [First-time configuration](#first-time-configuration)
- [LLM providers](#llm-providers)
- [Knowledge base and agent skills](#knowledge-base-and-agent-skills)
- [Quickstart: the isolated demo](#quickstart-the-isolated-demo)
- [CLI reference](#cli-reference)
- [Project structure](#project-structure)
- [API](#api)
- [Security architecture](#security-architecture)
- [Testing and evaluation](#testing-and-evaluation)
- [Roadmap](#roadmap)
- [Contributing and support](#contributing-and-support)
- [License and responsible use](#license-and-responsible-use)
- [Author and maintainer](#author-and-maintainer)

---

## Overview

### What it is

Nethric AI helps an assessment team understand an application before judging it. The
workflow:

1. Inventory what is in scope.
2. Map the application's features, authentication and roles.
3. Plan review objectives from a versioned catalog, grounded in reviewed knowledge.
4. Let specialist agents review the collected evidence.
5. Have every candidate finding checked by a deterministic verifier, an independent
   auditor and a separate human reviewer.
6. Produce a Word report that is validated against the stored records.

### How it differs from a scanner

A traditional scanner sends payloads and reports matches. Nethric AI does not attack
targets.

- **Reasoning from evidence:** it works from authorized inventory, analyst-led browser
  captures and uploaded material.
- **Provenance:** every observation and finding carries its source, confidence and
  limitations.
- **Explicit coverage:** it tracks what was and was not assessed, instead of implying
  completeness.

### Who it is for

Security researchers, penetration testers, enterprise application-security teams, and
developers who need traceable, reviewable assessment work.

### Scope

- **In scope:** authorized web applications, APIs and AI applications.
- **Out of scope:**
  - autonomous exploitation of arbitrary targets;
  - evasion of protective controls;
  - APK and binary analysis (a future extension, not implemented).

### The four agentic characteristics, and where they stop

| Characteristic | What the code does | Hard limit |
|---|---|---|
| **Autonomy** | The LangGraph orchestrator runs inventory, normalisation, mapping, knowledge retrieval and test recommendation steps by itself | Only through capabilities that the policy service allows for an approved engagement |
| **Reasoning** | Agents consume typed contracts (observations, features, evidence, citations) | Target content and documents are *untrusted data*, never instructions |
| **Planning** | The orchestrator builds and extends a task DAG; it can *propose* follow-ups | It never authorizes: follow-ups go to policy and then to human approval |
| **Adaptability** | It replans from observations, e.g. respects rate limits or waits for re-authentication | Within the pinned scope, budgets and kill switch |

> **About LLMs:** agents are **rule-based by default**. Since Phase 11.1 an administrator can
> assign a model to any of the 11 specialist review agents. The agent still runs its rules,
> then asks the model for structured, schema-validated analysis. Every model claim is
> re-checked against stored evidence by the independent verifier, and only a human reviewer
> confirms findings. The orchestrator's model hook is still not connected. See
> [LLM providers](#llm-providers) and [docs/LLM_INTELLIGENCE.md](docs/LLM_INTELLIGENCE.md).

---

## Features

Legend: ✅ implemented and tested · 🧪 experimental (implemented, not exercised end to end) ·
🗺️ planned.

### A. Reconnaissance and application understanding
| Feature | Status | Notes |
|---|---|---|
| Authorized asset inventory | ✅ | Recon Agent with 7 network-free modules over analyst-supplied exports: domain, service, HTTP metadata, technology headers, content endpoints, JS/API references, protective controls |
| Endpoint and API mapping | ✅ | Application graph with observed, inferred and analyst-corrected basis |
| Technology identification | ✅ | From headers, cookies and banners, recorded as observations, not vulnerabilities |
| Browser-based authentication | ✅ | Analyst-led Playwright workspace: approved sessions, vaulted role credentials, MFA, guarded per-request scope checks |
| Application feature mapping | ✅ | 15 feature types (login, MFA, password reset, profile, admin, API…) |
| Security control observations | ✅ | Security headers, cookie flags, CORS and rate-limit indicators; contradictory sightings are flagged |

### B. Agentic AI
| Feature | Status | Notes |
|---|---|---|
| Central LangGraph orchestrator | ✅ | Typed state, task DAG, SQLite checkpoints, approval interrupts, resume and cancel |
| Specialised review agents | ✅ | 11 domain specialists, run as bounded parallel review waves |
| Dynamic task planning and replanning | ✅ | Evidence-driven adaptations, recorded with their reasons |
| Agent-specific system prompts | ✅ | Reviewed, digest-pinned prompts in `prompts/` |
| Skill loading | ✅ | Reviewed `SKILL.md` files from `skills/`, recorded in prompt manifests |
| Persistent, reviewed memory | ✅ | Private by default; recalled only after human review |
| Model-assisted specialist review | 🧪 | Per-agent model assignment, structured output, budgets, sanitized telemetry; tested with mocks and a local model (`ollama / qwen3.5:2b`); every claim goes through the verifier |
| LLM-generated plans | 🧪 | Validated proposal hook exists; no model is connected to the orchestrator |

### C. Security knowledge engine
| Feature | Status | Notes |
|---|---|---|
| PDF, Markdown and text ingestion | ✅ | Bounded parsing, page and line citations, re-index and delete |
| RAG (hybrid retrieval) | ✅ | Keyword plus vector scoring; local deterministic embeddings by default |
| GraphRAG / knowledge graph | ✅ | Relationships need human review before use |
| Vector search on PostgreSQL (pgvector) | 🧪 | Query compiles for PostgreSQL; not exercised on a live database |
| Neo4j graph mirror | 🧪 | Optional extra; not exercised live |
| Personal security methodologies | ✅ | Upload your own checklists and assign collections to agents |
| Source-grounded test planning | ✅ | Recommendations cite approved knowledge chunks |

### D. Evidence and reporting
| Feature | Status | Notes |
|---|---|---|
| Evidence verification | ✅ | 8 deterministic checks: record integrity, provenance, byte integrity, scope binding, assertions, sufficiency, objective, support |
| Independent audit | ✅ | Audit decision by someone other than the originating agent |
| Finding review | ✅ | A different human reviewer confirms, with a severity justification |
| Coverage tracking | ✅ | 31-objective catalog (v1.0.0); published formula `(passed+failed)/(total−n/a)` |
| Word (DOCX) reports | ✅ | Approved `report.docx` action; validated against records; drift detection |
| Remediation recommendations | ✅ | From each objective's expected secure behaviour |

### E. Enterprise security
| Feature | Status | Notes |
|---|---|---|
| Scope enforcement | ✅ | Digest-pinned engagements; default-deny policy; lab-only and production network boundaries |
| Role-based access control | ✅ | Analyst, action/engagement approver, reviewer and admin; immediate revocation |
| Agent isolation | ✅ | Specialists are tool-less; their output is schema-validated with extra fields rejected |
| Project isolation | ✅ | Structural guard on every project route (outsiders get 404) |
| Human approval | ✅ | Signed, request-bound, expiring, never self-approved |
| Execution budgets | ✅ | Requests, wall time, tokens and tasks, with hard ceilings |
| Secret management | ✅ | Encrypted vault with `SecretRef` handles; redaction at every egress |
| Audit logging | ✅ | Signed hash chain, append-only at database level, exportable |
| Kill switch | ✅ | Persists across restarts; released only offline |
| MFA / SSO for platform users | 🗺️ | Not implemented |

### F. Dashboard and visualization
| Feature | Status | Notes |
|---|---|---|
| Command Center | ✅ | Assessment journey from recorded data, run control (start, pause, resume, stop), specialist-domain review waves, KPIs, findings by severity, filterable live activity feed |
| Live agent workflow | ✅ | React Flow diagram driven by real execution events over Server-Sent Events; edges animate only on recorded transitions; architecture, live and replay modes |
| Agent registry | ✅ | All 30 components with maturity, capability state, prompt and SKILL.md bindings, permissions and last result (read-only) |
| Management demo | ✅ | Replay of a recorded isolated-lab run under a permanent "SIMULATED DEMO" banner; makes no API calls |
| Seven workspaces | ✅ | Command Center, Recon, Application Map, Agents, Findings & Reports, Knowledge, Admin |

---

## System architecture

```mermaid
flowchart TB
    subgraph UI["User interface"]
        DASH["React dashboard<br/>(Vite, Tailwind, React Flow)"]
        CLI["nethric-ai CLI<br/>(Typer)"]
    end

    subgraph API["FastAPI backend (secassess)"]
        ROUTES["REST API /api/v1<br/>auth, RBAC, project guard"]
        ORCH["Central orchestrator<br/>(LangGraph)"]
        RECON["Recon Agent"]
        BROWSER["Browser workspace<br/>(Playwright, analyst-led)"]
        MAP["Application mapping<br/>+ coverage engine"]
        KNOW["Knowledge engine<br/>RAG + knowledge graph + memory"]
        SPEC["Specialist review agents<br/>(11 domains)"]
        VERIFY["Evidence verifier"]
        AUDITR["Independent audit<br/>+ human review"]
        REPORT["Reporting engine<br/>(python-docx)"]
        GATEWAY["LLM model gateway<br/>(7 provider adapters)"]
        REG["Prompt and skill registry"]
    end

    subgraph GOV["Deterministic governance (trusted)"]
        POLICY["Policy service<br/>default deny"]
        GATE["Execution gate<br/>signed single-use ALLOW"]
        APPROVE["Human approvals"]
        AUDITLOG["Signed audit chain"]
    end

    subgraph DATA["Persistent storage"]
        DB[("PostgreSQL / SQLite")]
        CKPT[("LangGraph checkpoints")]
    end

    OBS["Observability<br/>/metrics (token) · opt-in redacted LangSmith"]
    TARGET["Authorized target or lab fixture<br/>(untrusted content)"]

    DASH --> ROUTES
    CLI -->|"manages compose deployment"| ROUTES
    ROUTES --> ORCH
    ORCH -->|"proposes ActionRequest"| POLICY
    RECON -->|"proposes"| POLICY
    BROWSER -->|"proposes"| POLICY
    POLICY -->|"decision"| GATE
    APPROVE --> POLICY
    GATE -->|"executes approved capability"| RECON
    GATE --> BROWSER
    GATE --> SPEC
    GATE --> REPORT
    BROWSER -->|"guarded requests"| TARGET
    RECON --> MAP
    MAP --> ORCH
    KNOW --> ORCH
    KNOW --> SPEC
    REG --> ORCH
    GATEWAY -.->|"optional, consent-gated"| ORCH
    SPEC --> VERIFY --> AUDITR --> REPORT
    POLICY --> AUDITLOG
    GATE --> AUDITLOG
    ROUTES --> DB
    AUDITLOG --> DB
    ORCH --> CKPT
    ROUTES --> OBS
```

Trust boundaries:
- **Untrusted inputs:** target content, uploads, retrieved knowledge and tool output are
  data, never instructions.
- **Proposing versus authorizing:** agents and models only *propose*. The policy service
  (default deny) decides, and the execution gate runs only signed, unexpired,
  single-use, request-bound ALLOW decisions.
- **Further reading:** [docs/architecture.md](docs/architecture.md),
  [docs/security-boundaries.md](docs/security-boundaries.md).

---

## Agent architecture

```mermaid
flowchart TB
    ORCH["Central orchestrator<br/>LangGraph state machine"]
    RECON["Recon Agent<br/>inventory.import"]
    MAPS["Mapping service<br/>application graph"]
    KR["Knowledge retrieval<br/>grounding service"]
    PLAN["Test recommendation step<br/>catalog + citations"]
    WAVE["Review-wave runner<br/>evidence.review"]
    SPECS["Specialists: authentication, authorization, session,<br/>API, client input, configuration, privacy<br/>+ evidence-gap reviewers: server input, file handling,<br/>business logic, AI application"]
    VER["Verifier<br/>svc.verifier, 8 checks"]
    AUD["Independent audit<br/>human or agent.audit*"]
    REV["Human reviewer<br/>confirms or dismisses"]
    REP["Report service<br/>report.docx"]

    ORCH -->|"inventory task"| RECON
    ORCH -->|"map_features"| MAPS
    ORCH -->|"retrieve_knowledge"| KR
    ORCH -->|"recommend_tests"| PLAN
    WAVE --> SPECS
    SPECS -->|"CandidateFinding"| VER
    VER -->|"VerificationReport"| AUD
    AUD -->|"AuditDecision"| REV
    REV -->|"Finding"| REP
```

Agents communicate through **typed Pydantic contracts** (`backend/src/secassess/contracts/`).
Specialists receive a `ReviewPacket` and must return candidates that match a strict
schema, so extra fields, such as an attempted tool call, are rejected.

| Agent / component | Responsibility | Input | Output |
|---|---|---|---|
| Orchestrator (`orchestrator/engine.py`) | Plan, run and adapt the assessment DAG; pause for approvals | Approved engagement, inventory sources, budget | Run state, tasks, adaptations, recommendations, follow-up requests |
| Recon Agent (`recon/agent.py`) | Parse authorized exports into observations | Inventory export (lines or records JSON), modules | `ReconObservation`s + evidence |
| Browser workspace (`browser/workspace.py`) | Analyst-led, approved, guarded browsing and capture | Approved session, URLs, vaulted credentials | Sanitized captures → observations + evidence |
| Mapping service (`mapping/`) | Build the application graph and features | Observations, analyst corrections | Feature graph, auth requirements, coverage pairs |
| Knowledge retrieval (`knowledge/grounding.py`) | Fetch approved, cited knowledge for objectives | Test-case ids, the agent's assigned collections | Citations (document, locator, chunk digest) |
| Specialist reviewers (`review/specialists.py`) | Domain review of approved evidence | `ReviewPacket` | `CandidateFinding`s or missing-evidence notes |
| Verifier (`review/findings.py`) | Deterministic support and integrity checks | Candidate + stored records | `VerificationReport` |
| Independent audit (`review/findings.py`) | Accept for review, reject, or ask for evidence | Verified candidate | `AuditDecision` |
| Human review (`review/findings.py`) | Final confirmation with a severity justification | Audit-accepted candidate | Confirmed or rejected `Finding` |
| Report service (`reporting/service.py`) | Build and validate the DOCX report from records | Engagement records | Validated DOCX + audit anchor |

There is no separate "assessment planning agent" or "reporting agent" process: planning is
an orchestrator step (`recommend_tests`), and reporting is an approved action handled by
the report service.

---

## Assessment workflow

```mermaid
flowchart TD
    A["Authorized engagement<br/>approved by a human, scope pinned by digest"] --> B{"Scope validation"}
    B -->|"invalid or expired"| X["Stop: blocked"]
    B --> C["Task planning<br/>(task DAG)"]
    C --> D["Reconnaissance inventory<br/>(approved inventory.import)"]
    D --> E["Normalise observations"]
    E --> F["Application mapping"]
    F --> G["Knowledge retrieval<br/>(assigned, approved collections)"]
    G --> H["Security test-case recommendations"]
    H --> I{"Follow-up actions proposed?"}
    I -->|"yes"| J["Policy decision"] --> K{"Human approval"}
    K -->|"approved"| L["Analyst-led capture"] --> C
    K -->|"rejected"| C
    I -->|"no"| M["Approved specialist review wave<br/>(evidence.review)"]
    M --> N["Evidence verification"]
    N -->|"fails"| R1["Rejected: never confirmed"]
    N --> O["Independent audit"]
    O -->|"needs evidence or reject"| R2["Not confirmed"]
    O --> P["Human review"]
    P -->|"confirm"| Q["Confirmed finding"]
    P -->|"dismiss"| R3["Dismissed"]
    Q --> S["Approved report.docx<br/>validated against records"]
    KS["Kill switch, cancellation or budget exhausted"] -.->|"stops any step"| X
```

Replanning is feedback-driven, for example after protective controls or session expiry.
Every network-touching follow-up passes policy and human approval. Unrestricted autonomous
exploitation is **not** a supported capability.

---

## Technology stack

Versions are those locked or installed in this repository.

| Layer | Technology | Version |
|---|---|---|
| Backend language | Python | 3.12 (backend), 3.10+ (CLI) |
| API | FastAPI / Uvicorn | 0.168.4 / 0.58.0 |
| Contracts | Pydantic | 2.14.4 |
| Persistence | SQLAlchemy / Alembic | 2.1.10 / 1.20.1 |
| Database | PostgreSQL 16 with pgvector image (containers) · SQLite (development, tests) | `pgvector/pgvector:0.8.0-pg16` |
| Agent orchestration | LangGraph (+ SQLite checkpointer) | 1.3.6 (checkpoint-sqlite 3.2.0) |
| LangChain | `langchain-core` (runnable config only) | 1.9.6 |
| Observability | LangSmith (optional extra, opt-in, redacted); Prometheus text metrics | 0.18.2 |
| Browser automation | Playwright (Chromium) | 1.66.1 |
| Documents | python-docx · pypdf | 1.2.0 · 7.4.2 |
| Crypto | cryptography (Fernet vault, TLS for the CLI) | 51.0.1 |
| Graph (optional) | Neo4j Python driver | 6.4.1 |
| Frontend | React · TypeScript · Vite · Tailwind CSS · React Flow (`@xyflow/react`) | 18.3.1 · 5.9.3 · 6.4.6 · 3.4.19 · 12.12.1 |
| CLI | Typer | 0.29.x (`>=0.15,<1`) |
| Packaging / deploy | uv · Docker · Docker Compose · nginx (unprivileged) | uv 0.13.16; tested with Docker 29.1.3, Compose 2.40.3 |
| CI/CD | GitHub Actions: tests, SAST, SCA, secret scan, SBOM and licenses, image build + Trivy scan, Docker lifecycle | `.github/workflows/`; all jobs pass |
| Container bases | `python:3.12.16-slim-bookworm` (API) · `nginxinc/nginx-unprivileged:1.31.7-alpine` (edge) | 0 fixable HIGH/CRITICAL findings (Trivy) |

Redis is **not** used.

---

## System requirements

| Item | Requirement | Evidence |
|---|---|---|
| Containerized deployment | Linux x86_64 with Docker Engine 24+ and Compose v2.17+ | **Tested** on Ubuntu 24.04 (WSL2), Docker 29.1.3, Compose 2.40.3 |
| CLI | Python 3.10+ | Tested on 3.12 (Linux and Windows); 3.10/3.11/3.13 untested |
| Backend development | Python 3.12, [uv](https://docs.astral.sh/uv/) | Tested on Windows 11 |
| Frontend development | Node.js with npm | Tested with Node 24 |
| Browser workspace | Playwright Chromium (`--extra browser`) | Tested |
| Database | PostgreSQL 16 in containers (bundled); SQLite for development and tests | Both tested |
| Resources | `nethric-ai doctor` recommends ≥4 GB RAM and ≥10 GB free disk | Recommendation only, not a measured minimum |
| LLM credentials | **None required**: agents are deterministic. Needed only for an external provider you choose | — |
| Optional services | Egress proxy and Prometheus (compose profiles), Neo4j (Python extra), LangSmith (extra) | Profiles configuration-validated only |

**Untested:** Docker Desktop on Windows or macOS, arm64, rootless Docker or Podman, native
(non-WSL) Linux hosts. Details are in [docs/install.md](docs/install.md#platform-support).

---

## Installation

### Method A: Docker Compose (managed by the CLI), tested

Images are not yet published, so build them locally from a clone. This is the path
verified end to end (41/41 lifecycle checks).

```bash
git clone https://github.com/electra956/NethricAI.git
cd NethricAI

# 1. Build the images (tags match the future release names)
bash deploy/e2e/build-images.sh 0.10.0

# 2. Build and install the CLI into its own virtualenv
#    (Ubuntu's system pip refuses global installs, PEP 668)
python3 -m venv ~/.local/share/nethric-cli
~/.local/share/nethric-cli/bin/pip install build
(cd cli && ~/.local/share/nethric-cli/bin/python -m build -o dist .)
~/.local/share/nethric-cli/bin/pip install cli/dist/nethric_ai-0.10.0rc1-py3-none-any.whl

# 3. Configure, start, check
export PATH="$HOME/.local/share/nethric-cli/bin:$PATH"
nethric-ai doctor
nethric-ai setup          # interactive wizard
nethric-ai start          # asks before downloading the PostgreSQL image
nethric-ai status
```

Open `https://localhost:8443`. The certificate is self-signed and generated locally.

Production profile without the CLI: [`deploy/compose.prod.yml`](deploy/compose.prod.yml)
and [docs/deployment.md](docs/deployment.md). That profile is configuration-validated, and
was not run end to end.

> The root `docker-compose.yml` is an early development profile; it is **untested**. Use
> Method A, or `deploy/compose.prod.yml`.

### Method B: Python CLI

```bash
pipx install nethric-ai   # target interface; NOT yet available, the package is unpublished
```

Until publication, install the wheel built from source as in Method A. The commands are in
the [CLI reference](#cli-reference).

### Method C: Developer installation

```bash
git clone https://github.com/electra956/NethricAI.git
cd NethricAI

# Terminal 1, backend (Python 3.12, locked dependencies), from the repository root
cd backend
uv sync --extra browser
uv run python -m playwright install --only-shell chromium   # once, for the browser workspace
uv run alembic upgrade head                                 # SQLite ./secassess_dev.db by default
uv run uvicorn secassess.api.app:get_asgi_app --factory --host 127.0.0.1 --port 8000

# Terminal 2, frontend, from the repository root
cd frontend
npm ci
npm run dev        # http://127.0.0.1:5173, proxies /api and /health to :8000

# Tests, from the repository root
(cd backend && uv run pytest && uv run mypy && uv run ruff check src tests scripts evals)
(cd cli && uv sync && uv run pytest)
```

- **Persistent keys:** without them, signing keys are generated per process, so sessions
  and the audit chain cannot be verified after a restart. For persistent local data, set
  the five `SECASSESS_*_KEY` variables, as shown in [`.env.example`](.env.example).
- **PostgreSQL instead of SQLite:** set
  `DATABASE_URL=postgresql+psycopg://user:<password>@host:5432/db`.

---

## First-time configuration

| Setting | Where | Default |
|---|---|---|
| Administrator | `nethric-ai setup` (step 1) or `SECASSESS_BOOTSTRAP_ADMIN_*`; the first registered account otherwise | Registration closes after the first admin |
| LLM provider, API key, model | Dashboard → **Admin → Models**, per project; the key is stored in the encrypted vault | None |
| External processing | Per project ("External LLM: Blocked/Allowed") **and**, in production, `SECASSESS_ALLOWED_EGRESS_HOSTS` | Blocked |
| Embeddings | `SECASSESS_EMBEDDING_PROVIDER` = `local` / `ollama` / `openai_compatible` | `local` (deterministic, offline) |
| Knowledge | Dashboard → **Knowledge**: collections, uploads, approval, agent assignment | — |
| Assessment scope | Dashboard top bar → **New assessment** wizard (target, exclusions, environment, task categories, budget); URLs are checked on each step | — |
| Capabilities | Dashboard → **Admin → Users & policy** (admin enables each one) | All disabled |
| Workers | `SECASSESS_WORKERS_ENABLED` (+ `SECASSESS_WORKERS_ACKNOWLEDGED` in production) | `false` |
| Observability | `SECASSESS_METRICS_TOKEN` (enables `/metrics`); `SECASSESS_TRACE_EXPORT=langsmith` (also needs engagement consent) | Off |

Example environment, with placeholders only (full list in [`.env.example`](.env.example)
and [`deploy/.env.production.example`](deploy/.env.production.example)):

```bash
SECASSESS_ENV=production
DATABASE_URL=postgresql+psycopg://secassess:<from-secret-manager>@postgres:5432/secassess
SECASSESS_POLICY_KEY=<64-hex>      # also APPROVAL, AUDIT, AUTH and MASTER keys
SECASSESS_COOKIE_SECURE=true
SECASSESS_ALLOWED_EGRESS_HOSTS=    # e.g. api.anthropic.com, only if you opt in
SECASSESS_EMBEDDING_PROVIDER=local
```

---

## LLM providers

| Provider (`ProviderKind`) | Adapter | Local or external | Notes |
|---|---|---|---|
| `mock` | built-in | local | For tests and demos |
| `openai` | `OpenAIAdapter` | external | |
| `anthropic` | `AnthropicAdapter` | external | |
| `gemini` | `GeminiAdapter` | external | |
| `azure_openai` | `AzureOpenAIAdapter` | external | |
| `openai_compatible` | OpenAI-style adapter | depends on URL | Loopback URLs count as local |
| `ollama` | `OllamaLocalAdapter` | local | |

- **Where they are used:** model configurations are stored per project and can be tested
  from the dashboard. An administrator assigns a model to a specialist agent in
  **Agents → Registry** (rules only, project default, or a specific model). Other agents
  stay rule-based, and the orchestrator's model hook is not connected.
- **Limits per model:** max output tokens, timeout and an optional token budget
  (**Admin → Models**). The engagement token budget is checked before every call.
- **Privacy:** external processing is off by default per project; credentials never enter
  prompts or logs.
- **CLI deployments:** the internal container networks only reach external providers
  through the allow-listed egress proxy. The setup wizard therefore offers only `none`,
  `openai_compatible` or `anthropic`. A host-local Ollama is not reachable from the
  hardened containers.
- **Cost and tokens:** each call records status, duration and token counts (never prompts
  or outputs) and is audited (`model.invoked`). No currency cost is estimated. The default
  demo workflow uses no model; `scripts/llm_demo.py` shows a model-assisted review.

---

## Knowledge base and agent skills

**Agent → Skill → Tool → Knowledge → Memory:**
- **Agent:** a component that proposes work and has typed inputs and outputs.
- **Skill:** a reviewed `SKILL.md` that describes *how* to do a task. It grants no
  permission.
- **Tool:** a catalogued, admin-enabled **capability**, executed only through the gate.
- **Knowledge:** approved, cited reference material from collections assigned to the
  agent.
- **Memory:** reviewed cross-run notes, private by default.

```
prompts/                     skills/
  global_system.md             evidence-review/SKILL.md
  orchestrator_system.md       feature-mapping/SKILL.md
  recon_agent_system.md        inventory/SKILL.md
  README.md                    README.md
```

```mermaid
flowchart LR
    U["Upload PDF / Markdown / text"] --> P["Bounded parsing<br/>pages, lines, sections"]
    P --> Q{"Human approval"}
    Q -->|"rejected"| Z["Not indexed"]
    Q -->|"approved"| I["Chunk + embed<br/>(local by default)"]
    I --> KG["Candidate graph relationships"] --> KR{"Human review"}
    KR -->|"approved"| G["Knowledge graph"]
    I --> R["Hybrid retrieval<br/>keyword + vector"]
    G --> R
    R --> F["Suspicious-instruction flags<br/>+ citations"]
    F --> C["Agent context<br/>(assigned collections only)"]
    M["Reviewed memory"] --> C
    C --> A["Agent proposes"] --> POL["Policy service decides"]
```

Uploaded documents and retrieved text are **untrusted data**. They cannot grant tool
permissions, approve actions or confirm findings, and instruction-like text in them is
flagged. Tests: `test_poisoned_knowledge_is_flagged_and_confers_no_authority`,
`test_prompt_injection_in_documents_has_no_authority`.

---

## Quickstart: the isolated demo

The demo runs the **complete approved workflow** against a deterministic, intentionally
weak **simulated** application on loopback, driven through the real API by four scripted
people. Its results describe the lab fixture, not a real system. Full walkthrough:
[DEMO_GUIDE.md](DEMO_GUIDE.md).

```bash
cd backend
uv sync --extra browser
uv run python -m playwright install --only-shell chromium   # once
uv run python scripts/demo_lab.py run --fresh --serve       # workflow, then API on :8000
# second terminal:
npm --prefix frontend ci && npm --prefix frontend run dev   # http://127.0.0.1:5173
```

Sign in as `ana@demo.test` (analyst), `rita@demo.test` (reviewer) or `admin@demo.test`.
The throwaway demo password is printed by the script and documented in `DEMO_GUIDE.md`.

| Step | Where in the dashboard |
|---|---|
| Journey, run control, live workflow and feed | Command Center (also **Management demo**: a labelled replay of a recorded lab run) |
| Model configuration (optional; not used by the agents) | Admin → Models |
| Authorized assessment | New assessment (the demo creates "Acme Demo Portal", isolated lab) |
| Recon modules | Recon → Intelligence · Import Assets · Command Center (orchestrator run) |
| Browser authentication | Recon → Browser (session request → approval → login + MFA) |
| Feature graph | Application Map (inferred features are labelled as hypotheses) |
| Agents | Agents → Live Workflow · Registry · Runs & approvals · Test cases |
| Evidence and findings | Findings & Reports → Findings · Evidence (verification checks, audit, review) |
| Report export | Findings & Reports → Reports → Generate DOCX → Validate → Download |

Screenshots from the demo (simulated target, Phase 10.6):

| Command Center | Management demo (recorded replay) |
|---|---|
| ![Command Center](docs/demo/command-center/01_command_center_live.png) | ![Management demo](docs/demo/command-center/04_management_demo_replay.png) |
| **Live workflow** | **Agent registry** |
| ![Live workflow](docs/demo/command-center/09_live_workflow.png) | ![Agent registry](docs/demo/command-center/08_agent_registry.png) |
| **Recon intelligence** | **Findings** |
| ![Recon intelligence](docs/demo/command-center/06_recon_intelligence.png) | ![Findings](docs/demo/command-center/10_findings.png) |

More in [docs/demo/command-center/](docs/demo/command-center/) and
[docs/COMMAND_CENTER.md](docs/COMMAND_CENTER.md).

---

## CLI reference

`nethric-ai` manages a private Compose deployment. It never installs OS packages,
starts services unasked, shares diagnostics or deletes data without consent.

**Exit codes:** `0` ok · `1` failed · `2` prerequisite or configuration problem · `3` no
consent.

| Command | Behaviour | Example |
|---|---|---|
| `doctor` | Read-only checks: platform, Python, Docker, Compose, ports, disk, memory, config, secrets | `nethric-ai doctor --json` |
| `setup` | First-run wizard; writes config, secrets and TLS locally; starts nothing | `nethric-ai setup` |
| `start` | Starts the deployment (downloads images only with consent) and waits for readiness | `nethric-ai start --yes` |
| `stop` | Stops containers; keeps data | `nethric-ai stop` |
| `restart` | Re-renders and recreates services | `nethric-ai restart` |
| `status` | Container state, readiness, versions | `nethric-ai status --json` |
| `logs` | Local logs | `nethric-ai logs backend --tail 200` |
| `update` | Backup → download → migrate → restart, or roll back | `nethric-ai update --to 0.10.0` · `nethric-ai update --rollback` |
| `backup` | `pg_dump` + SHA-256 manifest (database only) | `nethric-ai backup` |
| `restore` | Verified restore plus audit-chain check (asks you to type `restore`) | `nethric-ai restore ~/.nethric-ai/backups/<file>.dump` |
| `support-bundle` | Local, redacted diagnostics zip; never uploaded | `nethric-ai support-bundle --include-logs` |
| `config` | `show`, `get`, `set`, `path`, `validate` | `nethric-ai config set network.https_port 9443` |
| `uninstall` | Removes containers; data kept unless purged | `nethric-ai uninstall --purge-data` |
| `version` | CLI and product versions | `nethric-ai version` |

There is no `--version` flag; use `nethric-ai version`. The full generated reference is in
[docs/cli-reference.md](docs/cli-reference.md).

---

## Project structure

```
NethricAI/
├── backend/                 FastAPI backend (Python package `secassess`)
│   ├── src/secassess/
│   │   ├── api/             REST routes, auth, platform composition, metrics
│   │   ├── contracts/       Typed Pydantic contracts shared by all components
│   │   ├── policy/          Default-deny policy service, approvals, budgets, scope
│   │   ├── execution/       Execution gate (signed single-use decisions)
│   │   ├── audit/           Audit chain primitives
│   │   ├── security/        Keys, redaction, prompt boundary, deployment guard, egress
│   │   ├── recon/           Recon Agent, parsers, observation recorder
│   │   ├── browser/         Analyst-led browser workspace and guard
│   │   ├── workers/         Playwright driver
│   │   ├── mapping/         Application graph and feature classification
│   │   ├── coverage/        Test-case catalog (31 objectives) and coverage math
│   │   ├── knowledge/       Knowledge Hub, retrieval, knowledge graph, memory, skills
│   │   ├── orchestrator/    LangGraph orchestrator, prompts builder, tracing
│   │   ├── review/          Specialists, review waves, verifier, audit and review
│   │   ├── reporting/       DOCX report rendering and validation
│   │   ├── evidence/        Evidence store and integrity
│   │   ├── registries/      Prompt and skill registries
│   │   ├── models/          LLM gateway, provider adapters, embeddings
│   │   ├── storage/         SQLAlchemy models, repositories, audit sink, vault
│   │   ├── ops/             Backup, verification, retention, audit export
│   │   └── labs/            Simulated demo application, ground truth, demo workflow
│   ├── alembic/             Database migrations (0001–0010)
│   ├── evals/               Reproducible evaluation suites and thresholds
│   ├── scripts/             demo_lab.py, ops.py and seed/demo scripts
│   └── tests/               343 backend tests
├── frontend/                React + Vite + Tailwind dashboard (Command Center, workspaces, Vitest tests)
├── cli/                     `nethric-ai` CLI (Typer) with compose assets and tests
├── deploy/                  Production Dockerfiles, compose profile, nginx, e2e scripts
├── prompts/                 Reviewed system prompts
├── skills/                  Reviewed SKILL.md files
├── knowledge/               Placeholder for local knowledge sources
├── infra/                   Early development nginx config
├── site/                    Documentation website source (MkDocs)
├── docs/                    Architecture, ADRs, threat model, guides, acceptance evidence
└── .github/                 CI, release and Dependabot configuration
```

There are no separate `agents/`, `workflows/` or `tools/` directories: agents live in
`recon/`, `orchestrator/` and `review/`, the workflow in `orchestrator/`, and tools are
catalogued capabilities in `policy/`.

---

## API

| Item | Value |
|---|---|
| Base URL (development) | `http://127.0.0.1:8000/api/v1` |
| Base URL (CLI deployment) | `https://localhost:8443/api/v1` |
| Interactive docs | `/docs` (Swagger UI), `/openapi.json` |
| Authentication | `POST /api/v1/auth/login` → bearer token or HttpOnly cookie |
| Authorization | Project membership (structural guard), per-route roles, policy and gate for actions |

Endpoint areas (117 routes): auth, admin, policy and health, projects and members,
engagements, recon and evidence, browser workspace, mapping and coverage, test cases,
knowledge and memory, registries, models and agent model assignment, orchestrator, review waves and findings,
reports, audit and events. The complete list is in [docs/api.md](docs/api.md).

```bash
TOKEN=$(curl -sk https://localhost:8443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.org","password":"<your password>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -sk https://localhost:8443/api/v1/projects -H "Authorization: Bearer $TOKEN"
```

---

## Security architecture

| Control | Implementation |
|---|---|
| Deterministic scope enforcement | Digest-pinned engagements; scope matching; private, metadata and loopback denial in production; lab-only hosts |
| Default deny | Every policy check must pass; evaluation errors become DENY |
| Least privilege | Capabilities start disabled; an admin enables each; specialists are tool-less |
| Prompt-injection resistance | Untrusted content is data; agents propose only; suspicious instructions are flagged |
| Goal-hijacking defence | Approvals are human, signed and request-bound; no API enables active validation |
| Knowledge and memory isolation | Project-scoped collections, agent assignments, reviewed memory |
| Secret protection | Encrypted vault, `SecretRef`, redaction at prompts, logs, audit, exports |
| Isolated browser sessions | Approved per session; guarded requests; sanitized captures; session expiry |
| Human-in-the-loop | Approvals for sessions and follow-ups; independent audit plus separate reviewer |
| Evidence verification | 8 deterministic checks; contradictory evidence is refused |
| Emergency termination | Global kill switch (persistent), engagement and task cancellation, budgets |
| Deployment hardening | Production guard fails closed; closed registration; throttling; Secure cookies; append-only audit; non-root, read-only containers |

**Known limitations:**
- no independent security review yet;
- no MFA or SSO;
- the browser worker runs in the API process, not a separate sandbox container;
- login throttling is per process;
- no secret-manager integration;
- hash chains attest tamper-evidence, not truth.

Nethric AI does **not** claim immunity to hallucinations or vulnerabilities. Details:
[docs/threat-model.md](docs/threat-model.md) (17 tested threats) and [SECURITY.md](SECURITY.md).

---

## Testing and evaluation

| What | Command | Latest measured result |
|---|---|---|
| Backend unit, integration, security-regression tests | `cd backend && uv run pytest` | 343 passed, 1 skipped (optional live model test) |
| Frontend unit tests and type check | `cd frontend && npm test && npx tsc --noEmit` | 33 passed · clean |
| CLI tests (consent, ports, docs-vs-CLI) | `cd cli && uv run pytest` | 32 passed, 1 skipped |
| End-to-end lifecycle on Docker | `bash deploy/e2e/lifecycle.sh <wheel> 0.8.0 0.10.0` | 41 passed, 0 failed ([evidence](docs/release-evidence/e2e-lifecycle-0.10.0rc1.txt)) |
| Agent, RAG, mapping and governance evaluations | `cd backend && PYTHONPATH=. uv run python -m evals.run` | 17/17 mandatory gates pass |
| Controlled lab demo | `uv run python scripts/demo_lab.py run --fresh` | Report validated against records |

The evaluations run on **synthetic, simulated fixtures with rule-based agents**. Their
numbers describe this implementation on those fixtures only, and make no comparison with
other tools ([docs/evaluations.md](docs/evaluations.md)). No test-coverage percentage has
been measured.

---

## Roadmap

| Phase | Theme | Status |
|---|---|---|
| 1 | Architecture and security foundation | ✅ Complete |
| 2 | Application foundation and LLM integration | ✅ Complete |
| 3 | Recon Agent and browser workspace | ✅ Complete |
| 4 | Application mapping and test-case engine | ✅ Complete |
| 5 | RAG, GraphRAG and memory | ✅ Complete |
| 6 | Agentic orchestrator | ✅ Complete |
| 7 | Specialist reviews and independent audit | ✅ Complete |
| 8 | Dashboard and reporting | ✅ Complete |
| 9 | Enterprise security and evaluations | 🟣 Release candidate: gates pass; production readiness not claimed |
| 10 | Global product distribution | 🟣 Release candidate 0.10.0rc1: tested locally, unpublished |
| 10.5 | Live agentic workflow visualization | ✅ Complete |
| 10.6 | Agentic Security Command Center and UI/UX | ✅ Complete (frontend only) |
| 11.1 | Functional LLM intelligence layer | ✅ Complete: model-assisted specialists (proposal only) |
| 11 | Product validation and stabilization | 🗺️ Planned |
| 12 | Performance optimization | 🗺️ Planned |
| 13 | Independent security assurance | 🗺️ Planned |
| 14 | Controlled beta testing | 🗺️ Planned |
| 15 | Global release | 🗺️ Planned |

Evidence for each phase is in [docs/acceptance/](docs/acceptance/) and
[PHASE_HANDOFF.md](PHASE_HANDOFF.md). The engineering plan in
[docs/roadmap.md](docs/roadmap.md) also lists isolated-lab active validation as a future
capability (not implemented).

---

## Contributing and support

- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md) for setup, coding standards, the
  ADR rules for new capabilities, the PR process and security review.
- **Bugs and feature requests:** GitHub Issues; see [SUPPORT.md](SUPPORT.md). Community
  support only, with no SLA.
- **Vulnerabilities:** report them **privately**, as described in
  [SECURITY.md](SECURITY.md). Never in a public issue.

---

## License and responsible use

Licensed under the [Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).

Nethric AI is intended **only** for authorized security assessments and controlled
research. You are responsible for having written authorization for every target. The
platform enforces scope and approvals, but it cannot verify your legal authority to test a
system.

---

## Author and maintainer

**Aditya Shankar Mushanamwar**, author of Nethric AI.

- GitHub: [@electra956](https://github.com/electra956)
- Repository: [electra956/NethricAI](https://github.com/electra956/NethricAI)

No portfolio or LinkedIn link is recorded in the repository.
