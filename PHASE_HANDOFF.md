# Phase handoff

## Current phase: 6 (Agentic Orchestrator, Skills & Dynamic Planning): **checkpoint passed**
Date: 2026-12-23. **Stop at the Phase 6 checkpoint. Do not start Phase 7 without owner approval.**

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **266 passed** (249 Phase 1–5 + 17 Phase 6) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 106 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| Alembic `0005_phase6_orchestrator` (SQLite) | upgrade and downgrade OK |
| `python backend/scripts/phase6_demo.py` | approval interrupt → simulated restart → resume → 2 iterations, 3 evidence-linked adaptations, PARTIAL (one rejected follow-up) |

Criteria F1–F14 and the demo transcript are in `docs/acceptance/phase-6.md`.

### Delivered in Phase 6
- **LangGraph orchestrator** (`secassess/orchestrator/engine.py`; `langgraph` 1.3.6):
  - **State:** typed, JSON-only `RunState`; tasks with ids, content keys, dependencies,
    attempts and results.
  - **Checkpoints:** durable SQLite checkpoints per run, with a run index and a human
    decision inbox (migration 0005).
  - **Workflow:** validate_scope → plan → dynamic selection over the dependency DAG
    (inventory → normalize → map_features → retrieve_knowledge → recommend_tests →
    policy_review → await_approvals) → evaluate_observations → identify_gaps →
    replan | finalize.
  - **Guards:** every node re-checks the kill switch, cancellation, the immutable
    `AuthorizationRef` (engagement id/version/pinned digest), the engagement window and the
    run step budget.
  - **Approvals and recovery:** human approvals at a LangGraph `interrupt`; resume after a
    restart or a crash without repeating completed tasks; cancellation while paused or
    running.
  - **Outcomes:** completed, partial, blocked, inconclusive or cancelled (awaiting_approval
    while paused); finite retries for transient failures only.
- **Authority model:**
  - Inventory runs only from analyst-supplied sources, through the Recon Agent (policy +
    gate).
  - Follow-ups are `ActionRequest`s decided by the policy service; ALLOW means approved
    *for the analyst* to execute.
  - The orchestrator cannot enable, register, approve or change status (statically
    tested).
- **Planning:** a deterministic planner plus an optional model planner whose output only
  passes through `PlanValidator` (closed kinds, run sources only, in-scope targets only,
  allowed capability only, allow-listed fields). Duplicate proposals are deduplicated by
  content key.
- **PromptBuilder:**
  - **System part:** reviewed `global_system` + `orchestrator_system@1.0.0` (new, seeded
    and reviewed) + the latest *reviewed*, digest-verified skills per task. Drafts are
    excluded.
  - **Untrusted part:** bounded RAG from assigned collections and redacted, bounded task
    state, both fenced.
  - **Manifests:** prompt/skill versions and digests and chunk ids, recorded in run state
    and audit.
- **Evidence-driven adaptation:**
  - New observations arriving mid-run trigger a replan.
  - Rate limits or blocks suppress follow-ups to that host.
  - An observed authentication surface re-ranks objectives.
  - An application session expiry adds an analyst re-authentication gap.
  - Every adaptation lists its evidence ids.
- **Tracing:** LangChain auto-tracing is force-disabled. `RedactedLangSmithTracer` (optional
  `tracing` extra) runs only when `SECASSESS_TRACE_EXPORT=langsmith` *and* the engagement
  allows trace export.
- **API** `api/orchestrator_routes.py` (start, list, view, approve, reject, resume, cancel);
  **demo** `backend/scripts/phase6_demo.py`; fixture exports in
  `secassess/labs/demo_fixture_exports.py`.

### Changes to earlier-phase code
- `registries/service.py`: seeds `orchestrator_system@1.0.0` and the `orchestrator_agent`
  definition.
- `api/platform.py`: orchestrator wired in; the checkpoint path is derived from the SQLite
  DB path (or `SECASSESS_CHECKPOINT_PATH`).
- `tests/test_api_and_boundaries.py`: new static check that the orchestrator cannot grant
  itself authority.
- Dependencies: `langgraph`, `langgraph-checkpoint-sqlite` (runtime); `langsmith` is a
  transitive dependency of `langchain-core` and is also listed under the `tracing` extra.

### Shipped safety state (unchanged)
- Workers are disabled by default; active validation is off; capabilities start disabled.
- External processing and trace export are off by default.
- The orchestrator generates no network traffic: it imports analyst-supplied exports and
  asks the policy service; the analyst executes approved follow-ups.

### Open items / blockers
1. **Checkpoint store is SQLite.** It is fine for a single process. Multi-worker or
   PostgreSQL deployments need `langgraph-checkpoint-postgres` (not added). Docker and
   PostgreSQL are still not installed here.
2. **Runs execute synchronously** inside API requests until they finish or pause. A
   background worker or queue is needed before long engagements.
3. **The model planner is optional and unexercised with a real model.** It is tested with
   fake models, including adversarial output. Wiring it to `ModelGateway` with a configured
   project model is a small adapter, not yet exposed in the API.
4. **No UI for orchestrator runs** (approve/reject/resume/cancel via the API or the demo).
5. **Feature auth requirements depend on browser captures.** Pure imports leave them
   unknown, so some rationales are thin.
6. **Carried over:**
   - egress proxy and `mapping.http_fetch` handler;
   - live PostgreSQL/pgvector/Neo4j/OCR;
   - the uv trampoline notice;
   - missing original source documents (ADR-001);
   - the Starlette `httpx2` deprecation warning.

### Next phase (7), once approved
Review and reporting (per `docs/roadmap.md`): a finding review workflow (including
revalidated historical findings from memory), reviewer independence, and python-docx
reports with limitations and integrity notes. Consider an orchestrator UI and a
background-worker execution model alongside it.
