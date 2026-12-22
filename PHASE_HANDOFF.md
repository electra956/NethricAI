# Phase handoff

## Current phase: 2 (Application Platform, LLM Settings & Registries): **checkpoint passed (Docker host blocker noted)**
Date: 2026-12-22. **Stop at the Phase 2 checkpoint. Do not start Phase 3 without owner approval.**

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest backend\tests` | **154 passed** (0 failed, 1 Starlette `httpx2` warning) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 48 source files` |
| `uv --directory backend run ruff check src tests` | `All checks passed!` |
| `npm --prefix frontend run build` (`tsc -b && vite build`) | `dist/assets/index-CS153E1M.js` — **0 errors** |

Phase 1 verification retained: all 148 Phase 1 tests continue to pass unchanged
(with `test_api_and_boundaries.py` updated per ADR-012 to permit `httpx` solely inside
`secassess/models/` and test read-only mode via `create_app(core=build_core())`).

Acceptance criteria B1–B13 are mapped to evidence in `docs/acceptance/phase-2.md`.

### Delivered in Phase 2
- **ADRs (`docs/decisions.md`)**: ADR-011 (Phase 2 scope), ADR-012 (`httpx` scoped to
  `secassess/models/` only), ADR-013 (PostgreSQL primary + SQLite local/test parity),
  ADR-014 (HMAC sessions + Fernet-encrypted backend secret vault).
- **Persistence & Migrations (`backend/src/secassess/storage/`, `backend/alembic/`)**:
  SQLAlchemy 2.x models & repositories with `project_id` isolation, durable hash-chained
  `DatabaseAuditLog`, Fernet-encrypted `DatabaseSecretVault`, and Alembic migration
  `0001_initial_phase2` (tested via `alembic upgrade head`).
- **Model Gateway (`backend/src/secassess/models/`)**:
  Provider-agnostic gateway enforcing `external_processing_allowed` and `PromptEnvelope`
  trust separation; deterministic `MockModelProvider` (plus `mock-fail-auth`,
  `mock-fail-timeout`, `mock-fail-rate-limit`); verified adapters via `httpx.MockTransport`
  for OpenAI, Anthropic, Gemini (`x-goog-api-key` header only), Azure OpenAI,
  OpenAI-compatible, and local Ollama.
- **Prompts, Skills & Versioned Registries (`prompts/`, `skills/`, `backend/src/secassess/registries/`)**:
  Reviewed `global_system.md`, `recon_agent_system.md`, and `SKILL.md` files for
  `inventory`, `feature-mapping`, and `evidence-review`. Versioned Prompt, Skill,
  Tool (read-only mirror of disabled governance `CapabilityRegistry`), and Agent
  registries with RBAC enforcement and audited denials.
- **Auth, Isolation & FastAPI Platform (`backend/src/secassess/api/`)**:
  `scrypt` password hashing, HMAC-signed expiring sessions (`svc.auth` distinct key),
  first-user bootstrap admin, per-project RBAC (`404` on cross-project access),
  New Assessment wizard validation (reject-don't-normalise URLs, network boundaries,
  finite budgets), model config & test endpoints (masked hints only), backend-driven
  `tasks`/`task_events` (REST + SSE stream), `/health` + `/health/ready`, and redacted
  error responses.
- **React/TypeScript Dashboard (`frontend/`)**:
  Vite + React 18 + TypeScript + Tailwind UI with Auth/Setup, Overview, Projects,
  4-step New Assessment Wizard, Model Settings (write-only key input + Test Model),
  Registries explorer, and Events & Audit chain viewer.
- **Docker Compose Dev Startup**:
  `docker-compose.yml` (`postgres` on internal-only network using `pgvector/pgvector:pg16`,
  `backend`, `frontend`), `backend/Dockerfile`, `frontend/Dockerfile`, `infra/nginx.conf`,
  and `.env.example`.

### Shipped safety state (unchanged from Phase 1)
- `PolicyConfig.workers_enabled = False`: execution tasks remain `blocked`.
- `PolicyConfig.active_validation_enabled = False`: zero active-validation capabilities.
- All catalogued capabilities start `disabled`; no handlers registered.
- Raw API keys are encrypted at rest and never returned in API responses, errors, events,
  or audit logs.

### Open items / blockers
1. **Docker & PostgreSQL not installed** on this workstation, so `docker compose up --build`
   and live PostgreSQL runtime checks could not be executed here. All migrations and SQLAlchemy
   models use portable types and are tested against SQLite.
2. **uv trampoline path notice**: after moving the repo directory from `Security_tool` to
   `NethricAI`, `uv run pytest`/`mypy` hit `uv trampoline failed to canonicalize script path`.
   Invoking `backend\.venv\Scripts\python.exe -m pytest` / `-m mypy` works cleanly; recreating
   `.venv` resolves the trampoline warning.
3. **Missing original source documents** carried forward from Phase 1 (ADR-001).
4. Starlette `TestClient` `httpx2` deprecation warning (tests only).
5. Production deployments must supply persistent `SECASSESS_*_KEY`, `SECASSESS_MASTER_KEY`,
   and PostgreSQL credentials from a secret manager (ephemeral keys are dev/test only).

### Next phase (3), once approved
Controlled workers (egress proxy with resolved-IP boundary and per-host rate limits),
`inventory.import` and `mapping.http_fetch` handlers, sandboxed Playwright
`mapping.browser_snapshot`, live PostgreSQL/Docker verification, and evidence capture
pipeline.
