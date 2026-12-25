# Decision log (ADRs)

Format: ID · date · status · decision · rationale · consequences.

---

### ADR-001 · 2026-12-22 · Accepted · Permanent contract lives in CLAUDE.md
**Decision:** The requirements supplied with the Phase 1 prompt pack are codified verbatim
in intent as `CLAUDE.md` and bind all phases.
**Rationale:** The "permanent contract" and "Version 3 technical reference" named in the
prompt were **not present** in the repository (it was empty). The requirement list in
the prompt pack is the best available source.
**Consequences:** When the original contract/V3 reference is supplied, reconcile and record
differences as a new ADR. Open item in `PHASE_HANDOFF.md`.

### ADR-002 · 2026-12-22 · Accepted · Adopt the recommended stack, introduced incrementally
**Decision:** React, TypeScript, Tailwind, React Flow (frontend); Python 3.12, FastAPI,
Pydantic v2, SQLAlchemy + Alembic, PostgreSQL + pgvector (backend); Playwright (browser);
LangGraph + LangChain-compatible model adapters, optional redacted LangSmith; python-docx;
Docker Compose; Typer CLI; uv for packaging/locking.
**Phase 1 installs only:** `pydantic`, `fastapi` (runtime); `pytest`, `httpx`, `mypy`, `ruff`
(dev). Resolved versions are locked in `backend/uv.lock` (Pydantic 2.14.4, FastAPI 0.168.4,
pytest 9.2.0, mypy 2.5.0, ruff 0.17.8).
**Rationale:** Minimal dependencies; each component is added in the phase that first
needs it, with its compatibility verified against official docs at that time.
**Consequences:** Redis and Neo4j remain optional and out of core until a phase justifies
them via ADR.

### ADR-003 · 2026-12-22 · Accepted · Python 3.12 as the backend runtime
**Decision:** Target Python 3.12 (`requires-python >=3.12`), even though 3.14 is installed.
**Rationale:** Broadest compatibility across the planned stack (LangGraph, Playwright,
psycopg, pgvector clients).
**Consequences:** uv pins the interpreter for the venv. Revisit when all dependencies
support newer versions.

### ADR-004 · 2026-12-22 · Accepted · HMAC-signed, request-bound policy decisions
**Decision:** The policy service signs each `AuthorizationDecision` (HMAC-SHA256) over its
canonical JSON, including the request digest. The gate verifies the signature, binding,
expiry and single use before executing.
**Rationale:** Executors must not trust the caller that carries a decision (which may be
an LLM-driven workflow). Symmetric keys suffice while policy and gate share a trust
domain.
**Consequences:** If the gate moves to a separate service/host, switch to asymmetric
signatures (Ed25519) so the gate holds only a verification key. Recorded as a
follow-up.

### ADR-005 · 2026-12-22 · Accepted · Three independent service identities
**Decision:** `svc.policy`, `svc.approval` and `svc.audit` each have separate keys. The
composition root rejects shared identities.
**Rationale:** Compromise or misuse of one function (e.g. policy) must not allow forging
another's artifacts (audit entries, approvals).

### ADR-006 · 2026-12-22 · Accepted · Reject-don't-normalise target parsing
**Decision:** Targets with credentials, encoded separators, dot segments, non-ASCII or
numeric-obfuscated hosts are rejected outright. Scope matching is exact on scheme, host
and port, with opt-in subdomains and segment-boundary path prefixes.
**Rationale:** Normalisation differences between our parser and the HTTP client or
browser are a classic scope-bypass source.
**Consequences:** Some legitimate but unusual URLs need analyst rewriting. IDN targets
need explicit punycode scope entries.

### ADR-007 · 2026-12-22 · Accepted · Active validation is absent, not just disabled
**Decision:** The default catalog declares no `ACTIVE_VALIDATION` capability.
`PolicyConfig.active_validation_enabled=False`, and the registry and gate refuse to enable
or wire one while it is false. Contract invariants force such capabilities to be
lab-only, `LAB_ONLY` network and approval-required.
**Rationale:** Contract §1: automated validation only in explicitly isolated local labs.

### ADR-008 · 2026-12-22 · Accepted · Phase 1 ships with workers disabled
**Decision:** `PolicyConfig.workers_enabled=False` by default, so every decision includes
`WORKERS_DISABLED`. No handlers are registered. The API is GET-only.
**Rationale:** The Phase 1 prompt requires that workers not be enabled. Tests that
exercise allow paths construct a non-default config explicitly, and a test asserts the
shipped config denies even a perfect request.

### ADR-009 · 2026-12-22 · Accepted · In-memory reference implementations behind interfaces
**Decision:** Audit, blob store, ledgers and registries are in-memory in Phase 1.
**Rationale:** Prove semantics with tests before choosing schemas. Durable
implementations (PostgreSQL, Alembic migrations) come in Phase 2 behind the same
interfaces.

### ADR-010 · 2026-12-22 · Superseded by ADR-011 · Frontend scaffold deferred to Phase 4
**Decision:** `frontend/` holds only its boundary README in Phase 1.
**Rationale:** No API surface for the UI to consume yet. Scaffolding it now would add
unverified dependencies.

### ADR-011 · 2026-12-22 · Accepted · Phase 2 application platform scope
**Decision:** Per owner Phase 2 instructions, Phase 2 delivers the React/TypeScript
dashboard (superseding ADR-010), FastAPI write API with auth and project isolation,
PostgreSQL + Alembic persistence, Model Gateway with encrypted secret storage and a
deterministic mock provider, versioned Prompt/Skill/Tool/Agent registries (with initial
reviewed prompts and `SKILL.md` files), backend-driven task/status events, and Docker
Compose development startup.
**Safety state unchanged:** `PolicyConfig.workers_enabled=False`,
`PolicyConfig.active_validation_enabled=False`, and no capability handlers are registered.
Target scanning, browsing and active validation remain deferred to later phases.

### ADR-012 · 2026-12-22 · Accepted · Scoped httpx usage for Model Gateway adapters only
**Decision:** Move `httpx` to runtime dependencies and permit importing it **exclusively**
under `secassess/models/`. All other packages (`contracts`, `policy`, `security`, `audit`,
`execution`, `api`, `storage`, `registries`) remain prohibited from importing raw HTTP,
socket, subprocess or browser modules.
**Controls:** Model adapters use explicit timeouts, disable redirects, enforce
`DataHandling.external_processing_allowed` for external providers, never place API keys
in URLs, and redact all error details before returning or logging.

### ADR-013 · 2026-12-22 · Accepted · PostgreSQL primary with SQLite local/test parity
**Decision:** Use SQLAlchemy 2.x with Alembic migrations targeting PostgreSQL
(`psycopg[binary]`) in Docker Compose and production. All column types remain portable so
automated tests and local non-Docker development can run against SQLite when PostgreSQL
is unavailable.
**Consequences:** Live PostgreSQL/Docker verification remains pending until Docker or
PostgreSQL is installed in the development environment (tracked in `PHASE_HANDOFF.md`).

### ADR-014 · 2026-12-22 · Accepted · Built-in HMAC sessions and Fernet secret vault
**Decision:** Authenticate human users in Phase 2 using per-user salted `scrypt` password
hashes and HMAC-SHA256 signed expiring bearer/cookie session tokens (derived from a
dedicated `svc.auth` signing key), with pluggable principal resolution for future OIDC.
Encrypt stored provider API keys using `cryptography.fernet.Fernet` (AES-128-CBC +
HMAC-SHA256) with a backend-controlled master key (`SECASSESS_MASTER_KEY`).
**Consequences:** Raw secrets never leave the backend vault; API responses return masked
hints only. Production deployments must supply persistent keys from a secret manager.

### ADR-015 · 2026-12-22 · Accepted · Phase 3 scope: Recon Agent and analyst-led browser workspace
**Decision:** Per owner Phase 3 instructions, deliver (a) a Recon Agent with seven selectable,
network-free inventory modules (domain/subdomain, service/port, HTTP metadata, technology +
security headers, content/endpoints, JavaScript/API references, observed WAF/rate-limit
indicators) fed only by approved passive-source *exports*, inventory exports, scoped analyst
observations and (isolated lab only) lab fixtures, running as `inventory.import` through the
policy service and `ExecutionGate`; and (b) an isolated, analyst-led Playwright browser
workspace running as `mapping.browser_snapshot` (always human-approved).
**Not delivered:** active scanners of any kind (no DNS queries, port probes or crawlers),
`mapping.http_fetch` handler, the egress proxy, UI panels (Phase 4).
**Safety state:** `PolicyConfig.workers_enabled` stays `False` by default; a deployment opts
in with `SECASSESS_WORKERS_ENABLED=true`. Capabilities still start disabled and a human admin
enables each one (`POST /api/v1/admin/capabilities/{id}/enable`, audited), which also wires
its handler. Enablement is in memory only, so a restart fails closed until re-enabled.
`active_validation_enabled` remains `False`; no active-validation capability exists.
**Discovered assets are observations:** `ReconObservation.authorized_target` is a fixed
`False` literal and no code path turns an observation into a `ScopeTarget`.

### ADR-016 · 2026-12-22 · Accepted · Playwright and socket confined to `secassess/workers/`
**Decision:** Add `playwright` as an optional extra (`uv sync --extra browser`) and permit
importing `playwright` and `socket` **only** under `secassess/workers/`. The workspace
(`secassess/browser/`) and recon (`secassess/recon/`) are driver-independent and import no
browser, socket or HTTP client. The platform imports the worker lazily, only when
`SECASSESS_BROWSER_DRIVER=playwright`. `test_api_and_boundaries.py` enforces this.
**Controls in the driver:** context-wide `route("**/*")` interception (navigations,
sub-resources, popups, analyst-typed URLs); service workers blocked; downloads refused;
WebSockets refused and recorded; background-networking Chromium features disabled; form
capture reads attributes only (never `.value`).

### ADR-017 · 2026-12-22 · Accepted · Session-scoped browser authorization with per-request re-checks
**Decision:** Opening a browser session is one `ActionRequest` (`mapping.browser_snapshot`,
start URL as target) that needs an approval from a different human `action_approver`; the
gate executes the signed single-use ALLOW decision by creating a fresh browser context.
Thereafter **every** request the browser makes is re-checked by the workspace guard before
it leaves the browser: session status/TTL/idle TTL, kill switch, engagement and task
cancellation, engagement status and pinned digest, engagement window, method allowlist,
`parse_target` + exclusions + scope + network boundary, resolved-IP boundary (production),
protective-control backoff, app-session expiry and per-request budget consumption. Each
decision is audited (`browser.request` permitted/blocked).
**Redirects:** Playwright does not route hops that Chromium follows natively (verified on
this host: a natively followed 302 hop bypassed the route). The driver therefore never lets
Chromium follow a 3xx: navigation redirects become a client-side redirect page so the next
hop is a fresh, routed navigation; sub-resource redirects are followed hop by hop with a
guard check per hop; method-preserving redirects of non-GET requests are refused.
**Bounds:** session lifetime = min(approval expiry, `max_session_ttl` ≤ 8h); idle TTL;
max sessions per engagement; max redirects and requests per analyst action.
**Rationale:** per-navigation human approval would make analyst-led login/MFA unusable,
while per-request deterministic re-checks preserve the scope/boundary/stop-rule guarantees.

### ADR-018 · 2026-12-22 · Accepted · Stable observation ids and audit-anchored tamper evidence
**Decision:** Observation id = `obs_` + SHA-256(project, engagement, module, kind, subject)
so re-observation merges (sightings, union of evidence refs) instead of duplicating. Every
write appends `observation.recorded` with the record digest to the signed audit chain;
evidence writes already anchor their SHA-256 (`evidence.recorded`). Verification re-derives
the digest, compares it with the stored digest **and** the latest audit anchor, re-hashes
every referenced evidence blob and checks the evidence anchor. An attacker who rewrites a
record and its stored digest is still caught by the anchor (unless they can also forge the
audit chain, which is HMAC-signed by the independent audit identity).
**Limits:** byte integrity only; not correctness, completeness or exploitability.

### ADR-019 · 2026-12-22 · Accepted · Resolved-IP pre-check as interim egress control
**Decision:** In production engagements the guard resolves hostnames (driver `resolve`) and
denies when any address is non-global, multicast or unresolvable. **Known limitation:**
Chromium resolves again at connect time (TOCTOU), so a fast-flux rebinding could still
reach a private address. This is defence in depth; the egress proxy that pins the checked
address remains on the roadmap and is required before production browser use at scale.
Isolated-lab engagements instead require the host to be a declared `lab_host`.

### ADR-020 · 2026-12-22 · Accepted · Phase 4 redefined: application mapping & test-case foundation
**Decision:** Per the owner's Phase 4 instructions, Phase 4 delivers the application graph,
feature tree, versioned security test-case catalog, feature-to-test mapping and coverage
states, plus the React Flow UI. This **replaces** the earlier roadmap's Phase 4 (LangGraph
planner, prompt review workflow, redacted tracing), which moves to a later phase.
**Not delivered:** any LLM/model-based inference. The only inferences are deterministic,
versioned rules (`rule:feature-classifier@1.0.0`, `rule:workflow-grouping@1.0.0`,
`rule:auth-requirement@1.0.0`, `rule:static-js-reference@1.0.0`). The `basis` field and
`inferred_by` id already accommodate model inferences when they are added.

### ADR-021 · 2026-12-22 · Accepted · Observed facts, inferences and analyst corrections are separate
**Decision:** Every graph node and edge carries `basis` ∈ {observed, inferred, analyst}.
*Observed* means derived deterministically from stored observations or hash-verified browser
captures. *Inferred* always carries `inferred_by`, a rationale and a confidence. An auth
requirement is observed only when demonstrated (unauthenticated 401/403/redirect-to-login, or
2xx without authentication). A requirement suggested only by authenticated access is
inferred at low confidence. Responses after a credential POST in an unauthenticated capture
prove nothing about anonymous access and are ignored for that purpose.
Analyst corrections are append-only, audited (`mapping.corrected`), validated against the
current graph, applied deterministically after inference, and **cannot** delete or override
an observed fact. Corrections whose target disappeared are reported as stale warnings.
Captures whose evidence bytes no longer verify are excluded and reported.

### ADR-022 · 2026-12-22 · Accepted · Test cases are versioned review objectives
**Decision:** The catalog (`coverage/catalog/baseline.yaml`, v1.0.0, 31 cases) is
schema-validated (`TestCase`, `extra="forbid"`: no payload/request fields can exist). Each
case has a semver version. `baseline.lock.json` pins content digests, so editing content
without bumping the version fails the tests. OWASP (Top 10 2021, API Top 10 2023) and CWE
references are included only where a clear correspondence exists and must be verified before
being cited in reports.

### ADR-023 · 2026-12-22 · Accepted · Coverage is a human-recorded state machine; unknown is never passed
**Decision:** Every mapped (feature, test case) pair starts `not_assessed`. Only humans
change states, along an explicit transition table. Results (`passed`/`failed`) need a reason
and evidence from the same engagement that still verifies. Per-action-approval cases must
pass through `pending_approval` and be released by a different `action_approver`.
Isolated-lab-only cases cannot start outside a lab. A stored pass or fail becomes
*effective* `inconclusive` when its evidence stops verifying or the test-case content
changes. Coverage = (passed+failed)/(total−not_applicable); pass rate = passed/(passed+failed).
Both are always reported with numerator and denominator. Mapping never auto-marks
`not_applicable`: unmet prerequisites make a pair `conditional`. Coverage changes never
execute anything.

### ADR-024 · 2026-12-22 · Accepted · Deterministic serialisation of set-valued fields (bug fix)
**Context:** `FrozenModel.digest()` serialised `frozenset` fields in iteration order, which
depends on the per-process string hash seed. Digests of models with multi-element sets
(e.g. `ApprovedEngagement.allowed_capabilities`) differed between processes (verified with
`PYTHONHASHSEED=1/2/3`). Pinned engagement digests therefore did not survive a restart; the
policy service failed closed (`ENGAGEMENT_DIGEST_MISMATCH`), but wrongly.
**Decision:** `FrozenModel` serialises set-valued fields as sorted lists in JSON mode.
**Consequence:** digests of models with multi-element sets change once. Engagements pinned by
earlier builds in an existing database will fail closed and must be re-approved (a new
version). Phase 1–3 test suites pass unchanged. A cross-process regression test was added.

### ADR-025 · 2026-12-23 · Accepted · Phase 5 redefined: RAG, GraphRAG and reviewed memory
**Decision:** Per the owner's Phase 5 prompt, Phase 5 delivers the Knowledge Hub,
permission-filtered hybrid retrieval with citations, an optional Neo4j-backed security
knowledge graph, agent knowledge assignments, reviewed cross-run memory, source-grounded
references for feature security objectives, and knowledge-derived skill proposals. The
agents/LangGraph phase (formerly "Phase 5" after ADR-020) moves to Phase 6.

### ADR-026 · 2026-12-23 · Accepted · pgvector without a new dependency; portable search path
**Decision:** Embeddings are stored in an `EmbeddingVector` column: pgvector `vector` on
PostgreSQL (migration `0004` runs `CREATE EXTENSION IF NOT EXISTS vector`) and JSON
elsewhere. The column has no fixed dimension so several models can coexist; an HNSW index
needs a fixed dimension and must be created per model at deployment. Retrieval scores
candidates in Python (cosine + BM25, fused by reciprocal rank) after **permission
filtering in SQL**. `KnowledgeHub.pg_candidate_sql()` holds the PostgreSQL candidate query
(`<=>` + `to_tsvector`).
**Limitation:** PostgreSQL is not installed on the Phase 5 workstation. The pgvector DDL was
verified by offline rendering, and the query by compilation only; neither ran live. The
portable path scans at most 20,000 candidate chunks per query.

### ADR-027 · 2026-12-23 · Accepted · Local deterministic embeddings by default
**Decision:** The default `HashingEmbedder` (signed feature hashing of words, bigrams and
character trigrams; 512 dimensions) runs locally and deterministically. OpenAI-compatible
and Ollama adapters live in `secassess/models/embeddings.py` (the only httpx package,
ADR-012). An adapter is *external* unless its endpoint is loopback. Chunks record their
embedding model; chunks from another model are excluded until re-indexed.
**Consequence:** Hashing embeddings capture lexical, not semantic, similarity. Grounding
thresholds were calibrated on the Phase 5 corpus and must be re-calibrated for another
model.

### ADR-028 · 2026-12-23 · Accepted · Knowledge permissions, privacy and external processing
**Decision:**
- **Collections:** GLOBAL (admins create; reviewers approve), PROJECT (members) or PRIVATE
  (owner only; admins do not override).
- **Retrievability:** only APPROVED documents in ACTIVE collections, filtered before
  ranking. Revocation and deletion apply immediately; deletion removes chunks, vectors,
  encrypted bytes and derived relationships, leaving a tombstone.
- **Approval:** a reviewer/admin other than the uploader, except for private notes, which
  the owner approves.
- **External embedding:** refused for private collections, for collections without
  `allow_external_embedding`, and for projects without external processing. That includes
  *queries*: vector search is disabled rather than sending a query out.
- **Storage:** original bytes are Fernet-encrypted with a key derived separately from the
  master key; stored chunk text is redacted.
- **Agents:** agents read only collections explicitly assigned to them for a project, and
  a private collection can be assigned only by its owner.

### ADR-029 · 2026-12-23 · Accepted · Security knowledge graph with a review gate; Neo4j optional
**Decision:** The knowledge graph lives in `kg_nodes` and `kg_edges`, separate from the
application graph. Relationships seeded from the reviewed catalog are APPROVED
(`seed:catalog@…`). Relationships extracted from approved documents (CWE, OWASP and
test-case mentions) are CANDIDATE until a human reviewer approves them, and only approved
edges are used for grounding or mirrored. `Neo4jMirror` (optional `graph` extra) writes
approved items with parameterised Cypher, fixed enum-derived labels prefixed `K*`, and
values only in parameters.
**Limitation:** Neo4j is not installed here. The mirror is tested against a fake driver
that records queries.

### ADR-030 · 2026-12-23 · Accepted · Reviewed cross-run memory; no payload accumulation
**Decision:**
- **Who writes:** only humans write memory, so nothing accumulates automatically. Content
  matching payload or evasion patterns (SQLi, script, traversal, command or template
  payloads, "bypass/evade … WAF/rate limit/detection", long encoded blobs) is refused and
  audited.
- **Scope:** memory is project-scoped, PRIVATE by default (author only), and versioned by
  lineage; a new approved version supersedes the old one. It is revocable.
- **Evidence:** findings, observation summaries and false-positive notes must cite
  evidence from their source engagement that still verifies.
- **Review:** PROJECT visibility needs a reviewer other than the author.
- **Recall:** recalled items are untrusted data. A historical finding is a hypothesis:
  `attach_current_evidence` requires verified evidence from a *later* engagement and never
  confirms the finding. Confirmation remains an independent finding review (CLAUDE.md §6).

### ADR-031 · 2026-12-23 · Accepted · Phase 6: LangGraph orchestrator with durable SQLite checkpoints
**Decision:**
- **Stack:** `langgraph` 1.x as a runtime dependency, with `langgraph-checkpoint-sqlite`.
- **State:** each run is a LangGraph thread with a JSON-only `TypedDict` state, checkpointed
  after every node in a SQLite store next to the database (or at
  `SECASSESS_CHECKPOINT_PATH`). A small `orchestrator_runs` table indexes runs, and
  `orchestrator_inbox` durably holds human approval and rejection decisions.
- **Approvals:** the human-approval point is a LangGraph `interrupt` in a dedicated
  `await_approvals` node that runs *after* the follow-ups are checkpointed. Re-execution on
  resume is idempotent: it re-reads the inbox and re-asks the policy service.
- **Recovery:** a crashed run resumes from its last checkpoint without repeating completed
  tasks.

**Limitation:** a PostgreSQL checkpointer (`langgraph-checkpoint-postgres`) is not wired
yet. Multi-worker deployments need it, or a shared checkpoint volume.

### ADR-032 · 2026-12-23 · Accepted · Orchestrator authority model
**Decision:** The orchestrator is an *agent* principal (`agent.orchestrator`). It cannot:
- enable capabilities, register handlers or engagements, change engagement status, or
  approve anything (statically checked in `test_api_and_boundaries.py`);
- use any task outside the closed `TaskKind` set (no shell, generic network or exploit
  task).

It can only:
- delegate analyst-supplied inventory sources to the Recon Agent, which goes through
  policy and the gate as the requesting analyst;
- submit follow-up `ActionRequest`s to the policy service.

A follow-up that reaches ALLOW becomes `approved_for_analyst`; execution stays analyst-led
(Phase 3 workspace). The immutable `AuthorizationRef` (engagement id, version, pinned
digest) and the window are re-checked before every node; any change blocks the run.

### ADR-033 · 2026-12-23 · Accepted · Planning: deterministic by default, model output only as proposals
**Decision:** The default planner is deterministic. An optional model planner (any
`PromptEnvelope → text` callable, e.g. the Phase 2 `ModelGateway`) may suggest proposals,
which pass `PlanValidator`:
- closed task kinds and an allow-listed set of fields;
- inventory only from the run's analyst-supplied sources;
- follow-up targets IN_SCOPE for the pinned engagement, an engagement-allowed capability,
  and no protective-control backoff.

Proposals are deduplicated by a content key. Replanning re-derives work; it never widens
scope, sources, capabilities or budgets.

### ADR-034 · 2026-12-23 · Accepted · PromptBuilder and prompt manifests
**Decision:**
- **System part:** the reviewed `global_system` and role prompts (new
  `orchestrator_system@1.0.0`), plus the latest **reviewed**, digest-verified version of
  each skill relevant to the task. Drafts and knowledge-derived skills awaiting review are
  excluded.
- **Untrusted part:** bounded RAG context from collections *assigned* to the agent, and
  redacted, bounded task state, both fenced via `add_untrusted`.
- **Manifest:** each build records prompt and skill ids, versions and digest prefixes,
  chunk ids, the system digest and the state digest, in run state and the audit log
  (`prompt.built`).

### ADR-035 · 2026-12-23 · Accepted · Tracing: LangChain auto-tracing disabled; redacted opt-in exporter
**Decision:** `langchain-core` brings `langsmith`, and with it environment-driven
auto-tracing. Every graph invocation therefore runs under `tracing_context(enabled=False)`.
`RedactedLangSmithTracer` (optional `tracing` extra) exports only small, redacted,
size-bounded summaries — node names, counts, final status — and only when
`SECASSESS_TRACE_EXPORT=langsmith` **and** the engagement's `trace_export_allowed` is true.

### ADR-036 · 2026-12-23 · Accepted · Explicit run outcomes and finite retries
**Decision:** A run ends `completed`, `partial`, `blocked`, `inconclusive` or `cancelled`.
While paused at the approval interrupt it is `awaiting_approval`.

| Outcome | When |
|---|---|
| blocked | authorization reference changed, window ended, run step budget hit, or every inventory task denied (reason recorded, e.g. budget) |
| inconclusive | no in-scope observations |
| partial | a task failed, was denied or rejected, or a material gap exists: knowledge unassigned, follow-up rejected/denied/stale, analyst re-authentication needed |
| completed | otherwise |

Transient task failures retry up to `max_attempts`; policy denials and human rejections
are never retried. Iterations, steps and follow-ups are bounded by `RunBudget`.

### ADR-037 · 2026-12-23 · Accepted · Phase 7: specialist reviews and evidence verification
**Decision:** Per the owner's Phase 7 prompt, Phase 7 delivers 11 typed specialist review
agents (authentication, authorization, session, API, client-side input, server-side input,
file handling, configuration, privacy, business logic, AI application), bounded parallel
review waves, a deterministic verifier, independent audit and human review leading to
Phase 1 `Finding` confirmation. Reporting (python-docx) moves to Phase 8 and isolated-lab
validation to Phase 9.

### ADR-038 · 2026-12-23 · Accepted · Specialists are deterministic and tool-less
**Decision:** Specialists receive a `ReviewPacket` containing:
- in-scope observations whose evidence bytes verify;
- feature ids;
- catalog expected behaviour;
- reviewed skill references;
- cited knowledge from collections assigned to their agent id;
- observed impact.

They return a `RawResult` (`extra="forbid"`, so tool calls or actions are rejected as
`invalid`). Every candidate carries machine-checkable `Assertion`s over the cited
observations, plus uncertainty and missing evidence. Where only active testing could
decide (server-side input, business logic), agents report missing evidence and never
guess. `needs_lab_validation` is a flag only: nothing is executed, and no
active-validation capability exists (ADR-007).

### ADR-039 · 2026-12-23 · Accepted · Review waves are an approved action with shared budgets
**Decision:** A wave is one `evidence.review` ActionRequest from a human analyst. It is
decided by policy, executed by the gate, and the capability is admin-enabled. Inside it:
- domains run in dependency levels in a thread pool (`max_parallel` ≤ 8);
- one shared budget covers the deadline, task count and total candidates;
- per-task timeouts discard late results and signal `should_stop`;
- cancellation and the kill switch cancel unstarted tasks and discard running results;
- only validated results are stored, and each is then verified.

There are no exploit chains: agents cannot act or call each other.

### ADR-040 · 2026-12-23 · Accepted · Verification checks and evidence-based impact
**Decision:** The verifier (`svc.verifier`) runs eight checks:

| Check | What it requires |
|---|---|
| provenance | evidence of this engagement, from an engagement-approved capability, with a recorded ALLOW decision |
| byte_integrity | bytes and anchor match (byte integrity only) |
| scope_binding | asserted observations belong to the cited evidence and are in scope, or are third-party references from in-scope scripts |
| assertions | every assertion still holds (false-positive guard) |
| sufficiency | the cited observation kinds can support the test objective |
| objective | test cases are mapped to the cited features and fall in the domain's areas |
| support | claimed roles, data, workflows and reachability are ⊆ what the graph *observed*; no escalation language (takeover, RCE, chained, …); severity ≤ the evidence-supported ceiling |
| record_integrity | the stored candidate matches its audit-chain anchor |

Impact analysis uses observed facts only.

### ADR-041 · 2026-12-23 · Accepted · Role separation, independent audit and fail-closed audit
**Decision:**
- **Collection, verification and audit are separate:**
  - collection is done by recon/browser principals;
  - verification is done by `svc.verifier`;
  - audit is done by a human reviewer or an `agent.audit*` principal, never the
    originating agent.
- **Audit decisions** are append-only and anchored in the audit chain; an edited decision
  is ignored.
- **Confirmation** needs a *different* human reviewer from the auditor, a severity
  justification, severity within the evidence ceiling, and a fresh re-verification at that
  moment. The result is a Phase 1 `Finding` whose contract requires an independent accepted
  review of its current digest.
- **Closed findings** are never reopened by duplicate sightings or re-verification.
- **Audit outage:** every state change is audited *before* it is stored. If the audit log
  is unavailable, the change is refused (`AuditUnavailableError`, HTTP 503).

### ADR-042 · 2026-12-23 · Accepted · DOCX reports as an approved, validated action
**Decision:**
- **Capability:** reports are produced by the catalogued `report.docx` capability
  (category `reporting`, no network). Like every capability, it ships disabled, an admin
  enables it, and it runs only through policy decision → `ExecutionGate`. Only human
  analysts can request it, and the engagement must approve the `reporting` category.
- **Source of truth:** a typed `ReportModel` built only from stored records: engagement
  and pinned scope, mapped features, the coverage matrix, candidates and confirmed Phase 1
  `Finding`s, evidence metadata (never evidence bytes), and reviewed prompts and skills.
  Rendering uses python-docx; every string passes `redact_text`.
- **Separation:** section 6 contains only CONFIRMED findings. Every other candidate is
  listed in section 7, "Unconfirmed observations (not findings)". A simulated
  (isolated-lab) engagement is labelled on the title page and in the limitations.
- **Validated before storage:** the generated bytes are reopened and checked against the
  model:
  - every finding's id, title, severity and justification, and every evidence reference,
    appear in section 6;
  - no unconfirmed title appears there;
  - the coverage figures and executive count match;
  - no secret-shaped text and no caller-supplied protected strings are present;
  - the integrity-scope note is present.

  A failure stores nothing. On success, `report.generated` is audited with the SHA-256 and
  model digest.
- **Drift:** `GET …/reports/{id}/validate` re-checks the bytes against the audit anchor,
  the document against its stored model, and the model against *current* records
  (finding ids and severities, coverage). It reports drift instead of silently
  regenerating.

**Consequences:** reports can be reproduced from records and checked later. Free-form
narrative is limited to what the records contain.

### ADR-043 · 2026-12-23 · Accepted · Admin role management with immediate revocation
**Decision:**
- **Endpoint:** `POST /api/v1/admin/users/{id}/roles` (admin only) sets a user's global
  roles. It is needed for real separation of duties between analyst, approver, auditor and
  reviewer. Admins cannot change their own roles. Every change is audited (`AUTH_EVENT
  roles_changed`, with before and after).
- **Token roles:** session tokens still carry roles, but every request now intersects
  them with the user's stored roles. A revocation therefore applies on the next request,
  while a grant needs a fresh sign-in, so a token can never gain roles.

### ADR-044 · 2026-12-23 · Accepted · Resettable demo lab and scripted end-to-end workflow
**Decision:**
- **Lab fixture:** the loopback lab fixture gains password reset (`/password/forgot`,
  `/password/reset`), admin views (`/admin`, `/admin/users`) and an object API
  (`/api/v1/users/{id}`) with deterministic per-role access, plus `FixtureState.reset()`.
- **Ground truth:** features, auth requirements and per-role access statuses are written
  by hand in `labs/demo_fixture_truth.py` and enforced by tests.
- **Workflow:** `labs/demo_workflow.py` drives the complete approved workflow through the
  public HTTP API as four distinct people, using an injectable browser driver.
- **CLI:** `scripts/demo_lab.py run --fresh` resets the demo directory and keys, starts
  the fixture, runs the workflow with real Chromium, then reopens and validates the
  report. `serve` exposes the state to the dashboard.
- **Configuration:** demo-only configuration (workers enabled, capabilities enabled by the
  demo admin) lives in the script, and shipped defaults are unchanged.

**Consequences:** the demo is reproducible and labelled simulated. Human decisions in it
are scripted and are documented as such in `DEMO_GUIDE.md`.

### ADR-045 · 2026-12-23 · Accepted · Nethric dashboard and record-kind distinction
**Decision:**
- **Palette:** near-black surfaces, venom green `#00E5A0` (mapped onto the Tailwind
  `cyan` scale so existing views inherit it) and violet `#7D5CFF`. On the dark background,
  text uses the 300/400 shades (AA contrast).
- **Record kinds:** a shared kit renders the five record kinds (observation, candidate,
  reviewed finding, limitation, simulated) as distinct badges with a legend, plus explicit
  loading, empty and error states.
- **Data source:** every view reads live backend state; there is no client-side mock
  data. The UI gives hints only, and authorization stays in the backend.

### ADR-046 · 2026-12-23 · Accepted · SQLite WAL journal with synchronous=FULL
**Context:** on the development volume (D:), a rollback-journal commit took 35 ms with no
contention and about 1 s under load. Each commit creates and deletes a `-journal` file.
The real-Chromium demo did not finish in 10 minutes.
**Decision:** file-backed SQLite databases open with `journal_mode=WAL` and
`synchronous=FULL`. WAL removes the per-commit file churn; FULL keeps every commit
(including audit events) durable, as before. In-memory databases are unchanged, and
PostgreSQL is unaffected.
**Consequences:** the clean-start demo completes in about 5 minutes. `-wal`/`-shm`
sidecar files appear next to the database (git-ignored).

### ADR-047 · 2026-12-23 · Accepted · Phase 9 scope; production profile fails closed
**Context:** the owner's Phase 9 prompt redefines Phase 9 as enterprise security,
evaluations and deployment. The roadmap had planned isolated-lab active validation as
Phase 9.
**Decision:**
- Phase 9 follows the owner's prompt, and isolated-lab validation moves to Phase 10. The
  contract is unchanged: no active-validation capability is added.
- `SECASSESS_ENV=production` activates a deployment guard
  (`security/deployment.py`). `build_platform` refuses to start, before touching storage
  or generating keys, unless all of these hold:
  - all five persistent keys are set;
  - the database is PostgreSQL with no placeholder password;
  - self-registration is off;
  - cookies are Secure;
  - CORS lists explicit non-localhost origins;
  - enabled workers are explicitly acknowledged.
- `scripts/ops.py check-config` runs the same check.

### ADR-048 · 2026-12-23 · Accepted · Append-only audit table at the database level
**Decision:** `UPDATE` and `DELETE` on `audit_events` abort via triggers on SQLite and
PostgreSQL (migration 0008, and `create_all`). The hash chain and signatures remain the
tamper-evidence mechanism. The triggers stop accidental or application-level mutation;
they do not stop a database superuser, which is why periodic signed exports
(`ops.py audit-export`) exist.

### ADR-049 · 2026-12-23 · Accepted · Closed registration, throttling, revocable sessions
**Decision:**
- **Accounts:**
  - After the bootstrap admin, only admins create accounts (`POST /api/v1/admin/users`;
    12-character minimum).
  - `SECASSESS_SELF_REGISTRATION=true` re-opens self-registration and is refused in
    production.
- **Login throttling:** failures are limited per account and per client address (fixed
  window, default 5 per 15 minutes). Failures and throttling are audited and never record
  the attempted password.
- **Session revocation:**
  - Logout revokes the token id server-side (`revoked_tokens`).
  - Admins can revoke all of a user's sessions or deactivate the account
    (`sessions_valid_after`, with millisecond issue times).
  - Effective roles remain token ∩ stored roles (ADR-043).
- **Cookies and headers:**
  - Cookies are HttpOnly, SameSite=Strict, and Secure in production.
  - The API sends nosniff, frame denial, no-referrer, a restrictive CSP, CORP, `no-store`
    on `/api`, and HSTS when enabled.

**Residual:** the throttle state is per process (a multi-instance deployment needs a
shared store). There is no MFA/OIDC for platform users yet.

### ADR-050 · 2026-12-23 · Accepted · Persistent kill switch with offline release
**Decision:**
- An admin engages the global kill switch through the API (with a reason). The
  engagement is audited.
- On every start, the platform re-engages the kill switch if the latest `kill_switch`
  audit event is `engaged`.
- Release is possible only through `ops.py kill-switch-release`, with an operator name and
  a reason, while the service is stopped. It is audited, and there is no API to release.

### ADR-051 · 2026-12-23 · Accepted · Built-in metrics, token-gated
**Decision:**
- `/metrics` exposes Prometheus text format with no new dependency.
- It is disabled unless `SECASSESS_METRICS_TOKEN` is set, and requires that bearer token.
  The edge proxy blocks it.
- Labels are route areas and status classes only, never identifiers.
- Gauges: kill switch, workers, audit event count.

### ADR-052 · 2026-12-23 · Accepted · Deterministic egress allow-list for external data flows
**Decision:**
- Model providers, remote embedding services and trace export call
  `security/egress.require_external_allowed(url)` before sending anything.
- In production, a non-loopback host must be listed in `SECASSESS_ALLOWED_EGRESS_HOSTS`,
  and trace export fails closed to a null tracer.
- This is in addition to the per-project consent checks (`external_processing_allowed`,
  `trace_export_allowed`).
- The compose profile gives the API no route to the internet except an optional,
  allow-listed forward proxy.

### ADR-053 · 2026-12-23 · Accepted · Operator tooling: backup, verify, retention, export
**Decision:** `ops/maintenance.py` plus `scripts/ops.py`:
- consistent SQLite online backup (refuses to overwrite) with an integrity check;
- verification of any database or backup (revision, row counts, signed audit chain with
  the audit key);
- JSON Lines audit export with a head hash;
- evidence retention, which deletes evidence *bytes* only:
  - metadata, the SHA-256 and the audit trail stay;
  - the purge is audited before deletion;
  - the default is a dry run.

PostgreSQL backups use `pg_dump` (docs/deployment.md) and are verified with the same
`verify` command after restore.

### ADR-054 · 2026-12-23 · Accepted · Structural project guard on every project route
**Context:** project membership was checked inside each handler. The Phase 9 isolation
sweep showed 22 of 63 project-scoped calls failing body validation (422) *before* the
project check ran.
**Decision:**
- After registration, every route whose path contains `{project_id}` gets a
  `project_guard` dependency inserted first. It resolves before body validation and before
  any handler code.
- `app.state.project_guarded_routes` records the count, and the isolation test asserts
  that every route is guarded and every outsider call returns 404.

### ADR-055 · 2026-12-23 · Accepted · Reproducible evaluation suites with owner-set gates
**Decision:**
- `backend/evals/` runs 6 suites on fixed local fixtures:
  - demo world;
  - hardened negative control;
  - mapping (Phase 4 held-out corpus);
  - retrieval (Phase 5 corpus);
  - evidence support (Phase 7 rig);
  - interruption recovery (Phase 6 rig).
- An independent oracle probes the fixture to judge claim truth.
- `evals/thresholds.yaml` was confirmed by the owner on 2026-12-23. Governance gates are
  zero-tolerance; quality floors sit slightly below the measured baseline; autonomy, cost
  and latency are informational.
- Every run records the environment, git commit, package versions, fixture digests and
  command.
- Results are comparable only with equivalent controlled environments. No external
  benchmark or superiority claim is made.

### ADR-056 · 2026-12-23 · Accepted · Disagreeing sightings are recorded, not merged away
**Context:** the hardened-fixture evaluation produced 6 false candidates. Observation ids
are stable per subject, and `_merge` let the latest sighting overwrite the attributes: a
stale export saying "missing" replaced a live capture saying "present". In that hardened
run, the scripted demo reviewer confirmed one such false claim.
**Decision:**
- **Recording:** when sightings disagree, the latest values are kept and the disagreeing
  attribute names are added to a sticky `conflicting_attributes` list, plus a limitation.
  Provenance-only keys are ignored.
- **Review packets:** contradicted attributes are withheld from specialists.
- **Verifier:** assertions on a contradicted attribute fail (the candidate is rejected)
  until an analyst reconciles the evidence.
- **Session reviewer:** it now treats a withheld attribute as unknown, not absent.

**Result:** hardened false candidates 6 → 0; demo findings unchanged.

### ADR-057 · 2026-12-23 · Accepted · Production container profile
**Decision:** `deploy/`:
- **Images:**
  - multi-stage backend image: pinned base, non-root uid 10001, no dev dependencies,
    health check, no implicit migrations;
  - edge image on unprivileged nginx with TLS 1.2/1.3, security headers, login rate
    limiting and `/metrics` blocked.
- **`compose.prod.yml`:**
  - PostgreSQL on an internal network with its password from a secrets file;
  - a one-shot `migrate` job;
  - an API with no published port and no internet route;
  - containers that are read-only, with `cap_drop: ALL`, `no-new-privileges`, and pids
    and memory limits;
  - optional `egress` (squid allow-list) and `monitoring` (Prometheus and alerts)
    profiles.

**Not verified locally (no Docker)**: CI must build, scan and smoke-test these profiles.

### ADR-058 · 2026-12-23 · Accepted · CI/CD and supply-chain gates
**Decision:**
- **`.github/workflows/ci.yml`:**
  - ruff, mypy, pytest;
  - Alembic upgrade/downgrade on a PostgreSQL service;
  - evaluation gates;
  - bandit and semgrep (SAST);
  - pip-audit and npm audit (SCA);
  - gitleaks (secrets);
  - Docker builds, Trivy (fail on fixable HIGH/CRITICAL) and an image SBOM;
  - CycloneDX SBOMs, a license inventory and the license policy
    (`deploy/license_policy.py`).
- **`release.yml`** pushes images only on version tags after a protected-environment
  approval. Dependabot covers pip, npm, Actions and Docker.

**Not executed:** no workflow has run, because nothing was pushed.

### ADR-059 · 2026-12-23 · Accepted · Phase 10 scope and the `nethric-ai` CLI
**Context:** the owner's Phase 10 prompt is product packaging and distribution. The
roadmap had planned isolated-lab validation as Phase 10; that moves to Phase 11.
**Decision:**
- **Package:** a separate, lightweight package `cli/` (`nethric-ai`, Typer, Apache-2.0)
  manages versioned compose deployments of prebuilt images. It does not bundle the
  backend.
- **Safety rules, enforced in code and tests:**
  - It never installs OS packages, starts services outside `start`/`restart`/`update`,
    shares diagnostics, or deletes data unasked.
  - Downloads, upgrades and destructive operations need consent. The interactive default
    is *no*; without a terminal it needs `--yes`; destructive actions need a typed word.
  - Exit codes: 0 ok, 1 failed, 2 prerequisite or configuration, 3 no consent.
- **State:** everything lives under one home directory (`NETHRIC_HOME`, default
  `~/.nethric-ai`, mode 0700). Secrets are 0600 and never printed.

### ADR-060 · 2026-12-23 · Accepted · Compose profiles, private defaults and the isolated demo
**Decision:**
- **Core project:** PostgreSQL, a one-shot `migrate` job, the API and the TLS edge.
  - Every container is non-root (apart from PostgreSQL's own entrypoint), read-only, with
    `cap_drop: ALL` and `no-new-privileges`.
  - Networks are internal; only the edge publishes, on `127.0.0.1` by default.
  - CORS is empty, because the dashboard is served same-origin.
- **Optional profiles:** `egress` (an allow-listed squid, required for any external
  provider) and `monitoring`.
- **Demo:** a **separate project** (`nethric-demo`) with its own image (backend, headless
  Chromium and the simulated lab) that shares nothing with real data.
- **Host-local providers:** Ollama on the host is not offered, because internal networks
  have no route to it.
- **Model keys:** API keys stay in the per-project vault, not in environment files.

### ADR-061 · 2026-12-23 · Accepted · Release pipeline with owner-gated publication
**Decision:** `release.yml`, triggered by a version tag:
1. **build:** wheel and sdist; images (linux/amd64 only); CycloneDX SBOMs; a Trivy gate;
   `SHA256SUMS`.
2. **verify:** checksum check, a clean install, and the full lifecycle test, including an
   upgrade from 0.8.0.
3. **publish** (environment `release`, with the owner as required reviewer):
   - push to GHCR;
   - cosign keyless signatures by digest, and a signed `SHA256SUMS` bundle;
   - SLSA build-provenance attestations;
   - a **draft** GitHub Release.
4. **pypi** (environment `pypi`, a separate approval): trusted publishing.

Nothing becomes public automatically: the draft release and GHCR visibility remain the
owner's actions.

### ADR-062 · 2026-12-23 · Accepted · Documentation generated or tested against the code
**Decision:**
- `docs/cli-reference.md` is generated from the Typer app (`python -m nethric_ai.docgen`).
- A test fails if the reference is stale, or if any user-facing document mentions a
  `nethric-ai` command or option that does not exist (with a negative-control test).
- The website source (`site/mkdocs.yml`) builds strictly, so broken links fail the build.
- Platform support is stated per platform as tested, CI-configured-but-not-executed, or
  untested. Compliance and performance claims are not made.

### ADR-063 · 2026-12-24 · Accepted · Phase 10.5 live workflow events, pause, and a frontend test runner
**Context:** The live workflow visualizer needs real execution status per agent, live
updates, refresh recovery and replay, without simulating activity and without weakening any
control.
**Decision:**
- A separate, redacted telemetry stream, `workflow_events` (migration `0009`), is fed by:
  - explicit `node.started` / `node.finished` events from the orchestrator node guard and
    the review-wave runner, with measured durations;
  - a pure projection of committed audit events, through a new
    `DatabaseAuditLog.add_listener` hook.

  The audit log stays the compliance record; telemetry authorizes nothing, and failures in
  it are counted and swallowed so they can never block execution or auditing.
- Delivery uses Server-Sent Events: `fetch` streaming with the bearer header, a
  `Last-Event-ID` cursor, and a bounded stream lifetime so clients re-authenticate.
  WebSockets were not needed.
- **Pause** is a durable per-run flag, checked by the node guard *after* the cancellation,
  kill-switch, scope and budget checks. It stops the run at a LangGraph `interrupt` and adds
  `RunStatus.PAUSED`. Only humans can pause; resume is the existing human-only endpoint.
- Frontend unit tests use **Vitest 3.2.4**, a dev dependency only, pinned exactly. No
  runtime dependency was added; diagram export is dependency-free.
- The visualizer shows the 11 specialists that exist. XSS, SQL injection and SSRF are
  mapped to the existing input-handling reviewers rather than invented as agents.

**Consequences:** history starts at migration 0009; the stream polls the database (0.4 s)
and is not load-tested; capability enablement is still in-memory per process, so after a
restart the architecture view shows capabilities as disabled.


## ADR-064: Phase 10.6 Command Center: workspace navigation, status colours, recorded demo
**Status:** accepted (owner decisions D1–D3, 2026-12-25).
**Context:** the Phase 10.6 brief asks for a command-center experience, an agent registry, a
recon workspace and a labelled management demo, without faking execution, models or findings.
The audit (`docs/COMMAND_CENTER.md` §1) found that every area already had a working screen
and backend route, while some brief items have no backend support (agent model calls,
per-agent configuration, token usage, separate XSS/SQLi agents).
**Decision:**
- **Frontend only (D2).** No new backend route, contract or migration. Missing functionality is
  labelled in the UI ("Rules · no model", "Not bound", "Not recorded", "Evidence gaps only",
  "category, not a separate agent") and listed in `docs/COMMAND_CENTER.md` §6.
- **Navigation:** 16 sidebar entries become 7 workspaces with tabs; no screen is removed.
- **Status colours (D3):** running (planning, executing) is purple, queued is blue, blocked
  is red (was amber); experimental maturity moves to cyan. Icons and text labels are kept.
- **Brand palette (owner request, 2026-12-25):** colours follow the brand site
  `https://nethricai.com/` (`css/styles.css` `:root`): background `#030712`, primary accent
  cyan `#00F2FE`, green `#00E5A0`, violet `#8B5CF6`, critical `#F43F5E`, warning `#EAB308`,
  cyan → green primary buttons.
- **Management demo (D1):** replays a recorded real isolated-lab run from a static fixture
  under a permanent "SIMULATED DEMO" banner; it never calls the API. Hand-scripted demo
  events were rejected.
- The wizard checks URLs and the authorization reference on the step where they are entered.
  The backend remains the authority.
**Consequences:** the demo fixture (436 KB) must be re-recorded if the event contract
changes; the registry stays read-only until the backend has per-agent configuration.


## ADR-065: Phase 11.1 LLM intelligence layer: model-assisted specialists, proposal only
**Status:** accepted (Phase 11.1 brief, 2026-12-25).
**Context:** the gateway, adapters, prompt boundary and prompt builder existed, but no agent
called a model. The brief asks for a reusable structured model interface, optional per-agent
models, validated output, budgets and sanitized telemetry, without letting a model authorize,
confirm findings or change scope.
**Decision:**
- **Scope:** only the 11 specialist reviewers can use a model in this phase. A
  `ModelAssistedSpecialist` wraps each rule-based specialist: rules always run; a model
  adds candidates only through the existing `RawCandidate` contract, each with one
  machine-checkable assertion, and the independent verifier re-reads the stored observation.
- **No new capability:** model-assisted review runs inside the approved `evidence.review`
  action (policy + execution gate), sends no traffic to targets and executes no tools.
  The explicit enable step is an administrator's per-agent assignment (default: rules).
- **Own adapters, not LangChain chat models:** the existing adapters already enforce the
  security rules (headers-only keys, no redirects, redacted errors, egress allow-list).
  Adding LangChain chat models would duplicate that surface. LangSmith export stays opt-in.
- **Budgets:** model calls charge an estimate (prompt/4 + max output tokens) to the policy
  ledger and are checked against durable call records, so the engagement token budget holds
  across restarts. A per-configuration token budget is optional. No currency cost estimate.
- **Data handling:** external providers need project consent, engagement consent and the
  provider on the engagement's allow-list. Local providers need none.
- **Telemetry:** call metadata only (`llm_calls`, `llm.call` workflow events, `model.invoked`
  audit). Prompts, outputs, private reasoning and credentials are never stored or exported.
- **Supporting changes:** a connection-relevant config change clears its test result;
  connection tests use the configured timeout; Ollama structured calls send `think: false`
  and a sized `num_ctx`; review waves accept `max_seconds` (≤ 900, the existing ceiling).
**Consequences:** migration `0010`; a new reviewed prompt `evidence_reviewer_system@1.0.0`
and agent definition `evidence_reviewer_agent@1.1.0`; model output quality is not claimed.
In the recorded real-model run, the verifier rejected every model claim.
