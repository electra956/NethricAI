# Phase handoff

## Current phase: 1 (Architecture & Security Foundations): **checkpoint passed**
Date: 2026-12-22. **Do not start Phase 2 without owner approval of this handoff.**

### Verification (real output, run from `backend/`)
| Command | Result |
|---|---|
| `uv run pytest` | **148 passed** (0 failed) |
| `uv run mypy` (strict, pydantic plugin) | `Success: no issues found in 33 source files` |
| `uv run ruff check src tests` | `All checks passed!` |

Tests by file: `test_scope.py` 52 · `test_policy_negative.py` 32 · `test_contracts.py` 19 ·
`test_execution_gate.py` 18 · `test_redaction_boundary.py` 15 · `test_audit_evidence.py` 7 ·
`test_api_and_boundaries.py` 5.

Acceptance criteria A1–A13 are mapped to evidence in `docs/acceptance/phase-1.md`.

### Delivered
- `CLAUDE.md` permanent contract (scope, agentic limits, deterministic enforcement, trust,
  data/secrets, evidence, engineering rules).
- Docs: architecture and boundaries with component and data-flow diagrams, security
  boundaries (trust zones, secrets, budgets, stop rules, failure states), STRIDE threat
  model mapped to tests, ADR-001 to ADR-010, roadmap, Phase 1 acceptance criteria.
- `backend/` (`secassess`, Python 3.12, uv-locked):
  - `contracts/`: Project, ApprovedEngagement (+scope, budget, data handling), Capability,
    Task (+state machine), ActionRequest, ApprovalRecord, AuthorizationDecision,
    Observation/UntrustedContent, Evidence/Provenance, Review, Finding and AuditEvent.
  - `policy/`: default-deny `PolicyService` with signed decisions, engagement/capability
    registries, digest-bound human approvals, budgets, cancellation/kill switch, strict
    scope and network-boundary checks, and a capability catalog (all disabled).
  - `execution/gate.py`: the only path to a handler. It verifies signature, binding, expiry,
    single use, stop rules, engagement status and budget.
  - `audit/`: hash-chained log signed by a separate audit identity, with redacted details.
  - `evidence/`: SHA-256 byte integrity, provenance bound to an allow decision, and
    project-namespaced blobs.
  - `security/`: separate signing keys, redaction, SecretRef vault, and the prompt
    boundary (reviewed prompts, fenced untrusted data).
  - `api/`: read-only FastAPI (`/health`, `/api/v1/policy/status`).
- Boundary READMEs: `frontend/`, `prompts/`, `skills/`, `knowledge/`, `infra/`.

### Shipped safety state
- `PolicyConfig.workers_enabled = False`: every decision denies with `workers_disabled`.
- No capability enabled, no handler registered, no active-validation capability declared,
  and the API has GET routes only.
- No code imports subprocess, socket, requests, httpx, urllib.request, pty or playwright
  (enforced by a test).

### Bug found and fixed during Phase 1
`PolicyService.decide` looked up the engagement a second time (for the audit record)
outside its fail-closed `try`. A registry fault would have raised instead of returning an
audited `DENY`. It is now guarded and covered by `test_evaluation_fault_is_deny`.

### Open items / blockers
1. **Missing source documents.** The "permanent contract" and "Version 3 technical
   reference" named in the prompt pack were not in the repository. CLAUDE.md was built
   from the requirement list in the prompt (ADR-001). Owner: supply them so they can be
   reconciled.
2. **Docker is not installed** on this machine, so Docker Compose (Phase 2) cannot be
   verified here.
3. Starlette warns that `TestClient` over `httpx` is deprecated in favour of `httpx2`.
   This affects tests only. Revisit when upgrading dependencies.
4. Before the gate is split into its own service, move it to asymmetric decision
   signatures (ADR-004).
5. The repository is `git init`-ed but nothing is committed yet. Awaiting owner review.

### Next phase (2), once approved
Persistence (PostgreSQL + Alembic) behind the existing interfaces, durable audit with an
anchored head, OIDC authentication and per-project RBAC, secret manager integration, a
write API for projects, engagements and approvals, a Typer CLI, Docker Compose and
pip-audit. Workers stay disabled through Phase 2.
