# Architecture (Phase 1)

Status: **Phase 1, foundations.** The security core is implemented and tested. Workers,
agents, browser, storage backends and the UI are defined as boundaries only.

## 1. Monorepo layout

```
Security_tool/
├── CLAUDE.md                 permanent contract
├── PHASE_HANDOFF.md          current phase status, blockers, next steps
├── docs/                     architecture, threat model, ADRs, roadmap, acceptance
├── backend/                  Python 3.12 package `secassess` (uv, FastAPI, Pydantic)
│   ├── src/secassess/
│   │   ├── contracts/        typed immutable contracts  ← implemented
│   │   ├── policy/           central policy service      ← implemented
│   │   ├── execution/        execution gate              ← implemented (no handlers)
│   │   ├── audit/            independent audit identity  ← implemented (in-memory)
│   │   ├── evidence/         provenance + SHA-256        ← implemented (in-memory)
│   │   ├── security/         keys, redaction, prompt boundary ← implemented
│   │   ├── api/              read-only FastAPI           ← implemented (GET only)
│   │   └── wiring.py         composition root
│   └── tests/
├── frontend/                 React + TS + Tailwind + React Flow   (boundary only)
├── prompts/                  reviewed, digest-pinned prompt templates (boundary only)
├── skills/                   reviewed agent skills                 (boundary only)
├── knowledge/                curated knowledge sources for RAG     (boundary only)
└── infra/                    Docker Compose, Postgres/pgvector     (boundary only)
```

Planned backend packages (later phases): `agents/` (LangGraph planner/summariser),
`workflows/` (graph definitions), `browser/` (Playwright sandbox), `storage/`
(SQLAlchemy/Alembic/pgvector), `reporting/` (python-docx), `observability/`
(structured logs, redacted tracing), `cli/` (Typer).

## 2. Boundaries

| Boundary | Owns | May call | Must never |
|---|---|---|---|
| **frontend** | analyst UI, approvals UI, graph views | API only | hold secrets; call tools directly |
| **api** | HTTP, authn/z of humans, request validation | policy, registries, storage | execute tools; bypass the gate |
| **agents** | planning, summarising, proposing `ActionRequest`s | prompt boundary, knowledge (read), policy.decide | sign decisions; approve; resolve secrets; call handlers |
| **prompts** | reviewed templates (digest-pinned) | – | contain secrets or client data |
| **skills** | reviewed, versioned procedures that map to capabilities | capabilities via the gate | grant themselves capabilities |
| **workflows** | LangGraph graphs; task state machine | agents, policy, gate | skip states or retry a denied action |
| **knowledge** | curated reference corpora, retrieval | storage (read) | be treated as instructions |
| **policy** | authorization decisions, scope, budgets, approvals, stop rules | registries, audit | depend on agents/LLMs |
| **execution** | the gate and capability handlers | handlers, budgets, audit | run without a valid decision |
| **browser** | sandboxed Playwright, egress proxy | network (in-scope only) | reach private ranges / metadata in production |
| **security** | keys, redaction, secret vault, prompt envelope | – | log key material |
| **storage** | Postgres, blobs, pgvector, project isolation | – | serve rows across projects |
| **reporting** | DOCX/Markdown exports of reviewed findings | storage (read) | include unreviewed findings as confirmed; include secrets |
| **observability** | structured logs, metrics, optional LangSmith | redaction | export unredacted payloads |
| **audit** | append-only hash chain, separate signing identity | – | be writable by agents/policy keys |
| **infrastructure** | Compose, networks, secrets injection | – | expose DB/vault publicly |

Import rules enforced by tests (`tests/test_api_and_boundaries.py`):
- `contracts` imports no other `secassess` package.
- `policy`, `security`, `audit` and `contracts` do not import `execution` or `api`.
- No module in Phase 1 imports `subprocess`, `socket`, `requests`, `httpx`,
  `urllib.request`, `pty` or `playwright`.

## 3. Component diagram

```mermaid
flowchart LR
  subgraph Human["Humans (trusted principals)"]
    AN[Analyst]
    AP[Approver]
    RV[Reviewer]
  end
  subgraph UI["frontend (React)"]
  end
  subgraph Core["backend: deterministic security core"]
    API[api - FastAPI]
    POL[policy service<br/>default-deny, signs decisions]
    REG[(engagement + capability registries)]
    APR[approval service<br/>separate key]
    BUD[budgets + cancellation]
    GATE[execution gate]
    AUD[(audit log<br/>hash chain, separate key)]
    EVD[evidence recorder<br/>provenance + SHA-256]
  end
  subgraph LLM["Untrusted reasoning zone"]
    AGT[agents / workflows]
    PB[prompt boundary<br/>reviewed prompts + fenced data]
    MOD[(model provider)]
    KN[(knowledge / RAG)]
  end
  subgraph Tools["Tool zone"]
    H[capability handlers]
    BR[browser sandbox + egress proxy]
  end
  TGT[(in-scope targets / isolated lab)]

  AN & AP & RV --> UI --> API
  API --> POL
  AGT -- ActionRequest (proposal) --> POL
  POL --> REG & BUD & APR
  POL -- signed decision --> GATE
  GATE --> H --> BR --> TGT
  H -- UntrustedContent --> EVD
  EVD --> AUD
  POL & GATE & APR --> AUD
  AGT --> PB --> MOD
  KN -- untrusted --> PB
  EVD -- redacted observations --> PB
```

## 4. Data flow: from proposal to evidence

```mermaid
sequenceDiagram
  participant A as Agent or Analyst
  participant P as Policy service
  participant H as Human approver
  participant G as Execution gate
  participant T as Handler (tool)
  participant E as Evidence recorder
  participant L as Audit log

  A->>P: ActionRequest(engagement digest, capability, target, estimate, origin)
  P->>P: kill switch, workers flag, engagement status/digest/window/env,<br/>capability enabled/allowed/env, requester role,<br/>target parse + scope + network boundary, budget, approval need
  P->>L: policy.decision (redacted)
  alt NEEDS_APPROVAL
    P-->>A: NEEDS_APPROVAL
    H->>P: approve(request) via approval service (signed, digest-bound, expiring)
    A->>P: ActionRequest + ApprovalRecord
  end
  P-->>A: AuthorizationDecision (HMAC-signed, TTL)
  A->>G: execute(request, decision)
  G->>G: verify signature, request binding, ALLOW, expiry, single use,<br/>kill switch, cancellation, engagement still approved, handler, consume budget
  G->>L: execution.started / execution.refused
  G->>T: ExecutionContext (should_stop polling)
  T-->>G: UntrustedContent
  G->>L: execution.finished
  G-->>A: ExecutionResult(TaskStatus)
  A->>E: record(decision, bytes, provenance, confidence, limitations)
  E->>L: evidence.recorded (sha256)
```

## 5. Key design choices

- **Signed decisions (HMAC-SHA256)** let the gate verify authorization without trusting
  the caller. Three independent identities, `svc.policy`, `svc.approval` and `svc.audit`,
  each have their own key. The composition root refuses shared identities.
- **Digest pinning.** Requests carry the engagement digest, approvals bind to the request
  digest, and reviews bind to the finding-body digest. Any edit invalidates downstream
  authority.
- **Every check runs and every reason is reported.** The policy collects all deny
  reasons, so operators see the full picture. `NEEDS_APPROVAL` is returned only when
  approval is the *sole* missing element.
- **Failure states are explicit.** `TaskStatus` has distinct terminal states: `DENIED`,
  `CANCELLED`, `BUDGET_EXHAUSTED`, `TIMED_OUT`, `FAILED`, `BLOCKED`. The transition table
  forbids running anything that was not first `AUTHORIZED`.
- **In-memory reference implementations** (audit, blobs, ledgers) sit behind small
  interfaces. Durable PostgreSQL implementations replace them in Phase 2 without
  changing contracts.

Details of trust boundaries, secrets, budgets and stop rules: `security-boundaries.md`.

## 6. Phase 3 additions: Recon Agent and browser workspace

```
backend/src/secassess/
├── contracts/recon.py     ReconObservation (stable id, scope status, provenance,
│                          evidence refs, limitations, authorized_target=False),
│                          browser capture contracts (FormSchema has no values)
├── recon/                 network-free: sanitize → parsers → 7 modules → scope labels
│   ├── agent.py           ReconAgent: imports via inventory.import (policy + gate),
│   │                      propose_followups() → agent ActionRequests needing approval
│   └── recorder.py        evidence + observations + audit anchors; verify()
├── browser/               driver-independent workspace: sessions, guard, capture
├── workers/               ONLY place allowed to import playwright/socket (ADR-016)
│   └── playwright_driver.py
├── labs/demo_fixture.py   deterministic loopback fixture for isolated-lab tests/demo
├── storage/recon_repositories.py  observations, evidence index, evidence blobs (0002)
└── api/recon_routes.py    enablement, imports, observations/verify, browser sessions
```

Data flow for a browser session:

```
analyst ── request_session ──▶ ActionRequest(mapping.browser_snapshot, start URL)
approver (≠ analyst) ── approve ──▶ ApprovalRecord bound to request digest
analyst ── open ──▶ PolicyService.decide ──▶ signed ALLOW ──▶ ExecutionGate.execute
                                                       └─▶ handler: fresh browser context
Chromium request (nav, sub-resource, redirect hop, popup) ──▶ route ──▶ workspace guard
   guard: session/TTL/idle · kill switch · cancellation · engagement status+digest+window
          · method · parse_target · exclusions/scope · network boundary · resolved IP
          · protective-control backoff · app-session expiry · budget  ──▶ audit
   allowed ─▶ fetch (no native redirect following) ─▶ sanitized metadata ─▶ capture buffer
analyst action completes ─▶ capture → records → modules → observations + evidence + anchors
```

## 7. Phase 4 additions: application mapping and coverage

```
backend/src/secassess/
├── contracts/mapping.py     GraphNode/GraphEdge (basis observed|inferred|analyst),
│                            MappingCorrection, TestCase(+Catalog), CoverageRecord/State
├── mapping/                 classify.py (rules) · builder.py (graph) ·
│                            service.py (corrections, feature tree) · accuracy.py
├── coverage/                catalog/baseline.yaml (+lock) · catalog_loader.py ·
│                            mapping.py (applicability) · service.py (state machine) · math.py
├── storage/mapping_repositories.py   corrections, coverage records + history (0003)
└── api/mapping_routes.py    graph · features (tree/detail) · corrections · testcases · coverage
frontend/src/components/mapping/   MappingView · ApplicationGraphView (React Flow) ·
                                   FeatureTreePanel · FeatureDetailPanel · CoverageMatrixView
```

Graph pipeline: stored observations + hash-verified browser captures → observed structure
(assets, endpoints, methods, pages, forms, fields, navigation, role access, demonstrated
auth requirements) → rule-based inferences (features, workflows, suggested requirements)
→ analyst corrections (append-only) → feature views → test-case mapping → coverage matrix.

## 8. Phase 5 additions: knowledge, GraphRAG and memory

```
backend/src/secassess/
├── contracts/knowledge.py   collections, documents, chunks, citations, hits, jobs,
│                            KG nodes/edges (review state), memory items
├── knowledge/               parsing.py (bounded, declared formats, OCR seam) · chunking.py
│                            embeddings.py (local hashing default) · injection.py (flags)
│                            hub.py (collections/docs/jobs/search/citations/assignments)
│                            graph.py (catalog seed, candidate extraction, review, Neo4j)
│                            grounding.py (objective references) · memory.py · skills.py
│                            agent_context.py (fenced, cited prompt context for agents)
├── models/embeddings.py     OpenAI-compatible / Ollama embedding adapters (httpx)
├── storage/vector.py        EmbeddingVector: pgvector `vector` on PostgreSQL, JSON elsewhere
└── api/knowledge_routes.py  hub, search, citations, graph review, references, memory, skills
frontend/src/components/knowledge/KnowledgeHubView.tsx
```

Retrieval: readable collections (permission rules) → approved chunks from the current
embedding model (SQL) → cosine + BM25 → reciprocal-rank fusion → cited, flagged, untrusted
hits. Grounding of an objective: catalog test case → approved KG edges (weaknesses/concepts)
→ approved `describes` edges → readable approved chunks, plus precise hybrid matches.

## 9. Phase 6 additions: LangGraph orchestrator

```
backend/src/secassess/
├── contracts/orchestrator.py   TaskKind (closed), TaskState, RunStatus, AuthorizationRef,
│                               RunBudget, InventorySource, PromptManifest
├── orchestrator/
│   ├── engine.py               StateGraph + SqliteSaver; nodes, guards, API (start/resume/
│   │                           approve/reject/cancel/view)
│   ├── planning.py             deterministic plans, PlanValidator, model-proposal parsing
│   ├── prompt_builder.py       reviewed prompts + reviewed skills | fenced RAG + state
│   └── tracing.py              NullTracer / RedactedLangSmithTracer (opt-in)
├── labs/demo_fixture_exports.py  deterministic lab inventory exports
└── api/orchestrator_routes.py
prompts/orchestrator_system.md
```

```
START → validate_scope → plan → select ─┬─ inventory ─────────┐
                ▲                        ├─ normalize           │ (dependency DAG,
                │                        ├─ map_features        │  dynamic selection,
                │                        ├─ retrieve_knowledge  │  finite retries)
                │                        ├─ recommend_tests     │
                │                        ├─ policy_review → await_approvals (interrupt)
                │                        └─ (none ready) → evaluate_observations
                │                                              → identify_gaps
                └──────── replan (≤ max_iterations) ◄──────────┘ → finalize → END
every node: kill switch · cancellation · AuthorizationRef + window · step budget
```

## 10. Phase 7 additions: specialist reviews, verification and audit

```
backend/src/secassess/
├── contracts/assessment.py   SpecialistDomain, Assertion, ImpactAssessment, CandidateFinding,
│                             VerificationReport (8 checks), AuditDecision, states
├── review/
│   ├── specialists.py        11 tool-less reviewers; ReviewPacket; RawResult (extra=forbid)
│   ├── waves.py              PacketBuilder; ReviewWaveRunner (evidence.review via gate;
│   │                         dependency levels, thread pool, timeouts, budget, cancel)
│   ├── findings.py           FindingService: submit/merge, verify, audit, review → Finding
│   └── impact.py             observed-only impact + severity ceiling
└── api/review_routes.py
```

```
evidence (collection) ──► specialist (agent, no tools) ──► candidate ──► verifier (svc)
   recon/browser            ReviewPacket only               │ 8 checks, all must pass
                                                             ▼
            confirmed Finding ◄── human reviewer ◄── independent auditor (≠ originator)
            (Phase 1 contract)    (≠ auditor; severity    accept_for_review / reject /
                                   justification; fresh    needs_more_evidence
                                   re-verification)
every state change: audit-chain append first (fail closed on outage)
```

## 11. Phase 8 additions: dashboard, demo lab and DOCX reports

- **`secassess/reporting/`**
  - `docx_report.py`: `ReportModel` → python-docx rendering (`render_docx`), plain-text
    extraction (`docx_text`) and `validate_docx`.
  - `service.py`: `ReportService`, the handler of the approved `report.docx` action. It
    builds the model from stored records, renders, validates, audits `report.generated`
    and stores a `ReportRow` (migration `0007`). It also lists, downloads and re-validates
    reports (drift). ADR-042.
- **API**
  - `api/report_routes.py`: generate, list, download, validate.
  - `api/admin_routes.py`: user list and role management (ADR-043), and the engagement
    overview aggregate that feeds the dashboard.
- **Demo lab** (ADR-044)
  - `labs/demo_fixture.py` adds password reset, admin and object-API routes, plus
    `FixtureState.reset()`.
  - `labs/demo_fixture_truth.py` adds Phase 8 feature, auth and per-role ground truth.
  - `labs/demo_workflow.py` runs the end-to-end workflow through the HTTP API as four
    people.
  - `scripts/demo_lab.py` provides the clean-start CLI (`run --fresh`, `serve`).
- **Frontend** (ADR-045): `frontend/src/components/nethric/` has the shared kit (record-kind
  badges, legend, loading/empty/error states) and views for Overview, Projects, Recon,
  Browser Workspace, Test Cases, Agent Control Center, Findings, Evidence, Audit, Reports
  and Settings. The existing Mapping, Knowledge Hub and Registries views are reused under
  the new navigation.
- **Storage:** file-backed SQLite uses the WAL journal with `synchronous=FULL` (ADR-046).

## 12. Phase 9 additions: hardening, evaluations and deployment

- **`security/deployment.py`:** the `DeploymentSettings` profile and the production guard,
  which `build_platform` enforces before touching storage (ADR-047).
- **`security/egress.py`:** the allow-list check called by model adapters, remote
  embeddings and trace export (ADR-052).
- **`api/app.py`:**
  - settings-driven CORS and cookies;
  - a security-header and metrics middleware;
  - closed registration;
  - login throttling (`api/auth.py: LoginThrottle`);
  - revocation checks in `current_user`;
  - the structural `project_guard` prepended to every `{project_id}` route (ADR-054).
- **`api/admin_routes.py`:** create, deactivate and revoke-sessions for users; the kill
  switch; token-gated `/metrics` (`api/metrics.py`).
- **`storage`:**
  - `revoked_tokens` and `users.sessions_valid_after` (migration 0008);
  - append-only triggers on `audit_events` (ADR-048);
  - `DatabaseAuditLog.count()` and `latest()`;
  - kill-switch re-engagement at start-up (ADR-050).
- **`recon/recorder.py`, `review/waves.py`, `review/findings.py`:** disagreeing sightings
  are recorded, withheld from specialists and refused by the verifier (ADR-056).
- **`ops/maintenance.py` + `scripts/ops.py`:** backup, verify, audit export, retention,
  config check, kill-switch release (ADR-053).
- **`backend/evals/`:** oracle, 6 suites, owner-confirmed thresholds, result records
  (ADR-055).
- **`deploy/`:** hardened images, `compose.prod.yml`, TLS edge, egress proxy, Prometheus
  alerts, license inventory and policy (ADR-057).
- **`.github/`:** CI, release and Dependabot (ADR-058).
