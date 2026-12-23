# Phase handoff

## Current phase: 7 (Specialist Reviews, Evidence Verification & Audit): **checkpoint passed**
Date: 2026-12-23. **Stop at the Phase 7 checkpoint. Do not start Phase 8 without owner approval.**

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **282 passed** (266 Phase 1–6 + 16 Phase 7) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 113 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| Alembic `0006_phase7_findings` (SQLite) | upgrade and downgrade OK |

Criteria G1–G15 and a real wave summary are in `docs/acceptance/phase-7.md`.

### Delivered in Phase 7
- **11 typed specialist agents** (`secassess/review/specialists.py`): authentication,
  authorization, session, API, client-side input, server-side input, file handling,
  configuration, privacy, business logic, AI application.
  - **Behaviour:** deterministic and tool-less. They see only a `ReviewPacket`.
  - **Output:** candidates with machine-checkable assertions, uncertainty, missing
    evidence and observed impact. Where only active testing could decide, they report
    missing evidence; `needs_lab_validation` is a flag only.
- **Bounded parallel review waves** (`review/waves.py`):
  - A wave is one approved `evidence.review` action (policy + gate; the capability is
    admin-enabled).
  - Dependency levels; thread pool ≤ `max_parallel`; a shared deadline, task and candidate
    budget; per-task timeouts with late results discarded; cancellation and kill switch.
  - Results are validated with `extra="forbid"`, so tool calls or actions are rejected.
- **Verifier** (`review/findings.py`, `svc.verifier`):
  - **Checks:** provenance, byte integrity, scope binding, assertions (false-positive
    guard), sufficiency, objective, support, record integrity.
  - **Support** means claimed impact is ⊆ observed impact, there is no escalation
    language, and severity is within the evidence ceiling.
- **Impact analysis** (`review/impact.py`): roles observed accessing a feature, data
  categories from form schemas, workflows. Reachability counts only when observed.
- **Lifecycle:**
  - Submission merges duplicates by fingerprint (closed findings are never reopened), then
    verification runs.
  - An independent auditor (human reviewer or `agent.audit*`, never the originating
    agent) records append-only, audit-anchored decisions.
  - A different human reviewer gives a severity justification within the evidence
    ceiling; a fresh re-verification runs; the result is a Phase 1 `Finding` (CONFIRMED or
    REJECTED).
  - Every state change is audited first, so an audit outage refuses the change.
- **API** `api/review_routes.py`: run wave, list/get findings, audit, review (503 when the
  audit log is unavailable). The admin enable endpoint now supports `evidence.review`.
- **Persistence:** migration `0006` (candidate findings, verification reports, audit
  decisions, findings).

### Changes to earlier-phase code
- `api/recon_routes.py`: the admin enablement endpoint installs the review-wave handler
  for `evidence.review`.
- `api/platform.py`: findings service and wave runner wired in.
- `tests/test_api_and_boundaries.py`: new static check that specialists import nothing
  that could act (execution, policy, drivers, models, storage, network, subprocess).

### Shipped safety state (unchanged)
- Workers disabled by default; active validation off and absent; capabilities start
  disabled (`evidence.review` included).
- No component executes validation, sends traffic, or confirms a finding without the
  independent audit + human review sequence.

### Open items / blockers
1. **Specialists are rule-based.** They cover what passive lab evidence can support. A
   model-backed specialist can plug into `SpecialistAgent` (its output is validated
   identically) but is not wired to `ModelGateway` yet.
2. **Sufficiency rules are explicit for 7 objectives** (`SUFFICIENT_KINDS`). Other
   objectives accept any cited observation kind, so extending the table is needed as
   specialists grow.
3. **Specialist knowledge depends on assignment.** Specialists retrieve knowledge only
   from collections assigned to `agent.review.<domain>`, and none are assigned by
   default.
4. **Users cannot be granted the reviewer role via the API.** The bootstrap admin holds
   all roles; per-project role management for reviewers/auditors is needed for real
   separation of duties in the UI and API.
5. **Execution model:** waves run synchronously in the request; threads that time out are
   abandoned, not killed. Agents must honour `should_stop`.
6. **No UI** for review waves, audit or review.
7. **Carried over:** live PostgreSQL/pgvector/Neo4j/OCR/Docker; egress proxy;
   `mapping.http_fetch`; PostgreSQL LangGraph checkpointer; uv trampoline notice; missing
   original source documents (ADR-001); Starlette `httpx2` deprecation warning.

### Next phase (8), once approved
Reporting (per `docs/roadmap.md`): python-docx reports containing only confirmed
`Finding`s, with severity justification, limitations, evidence references and integrity
notes; golden tests; no secrets in exports.
