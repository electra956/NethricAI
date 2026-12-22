# Phase 2 acceptance evidence

Status: **Passed** (2026-12-22), with Docker Compose / live PostgreSQL runtime
verification explicitly noted as a host-environment blocker (`docker` and `postgres`
are not installed on this workstation).

| # | Criterion | Evidence |
|---|---|---|
| B1 | React/TypeScript dashboard builds cleanly | `npm --prefix frontend run build` (`tsc -b && vite build` → `dist/assets/index-*.js`, 0 errors) |
| B2 | FastAPI backend with health checks, auth, RBAC & typed APIs | `backend/src/secassess/api/{app,auth,schemas,platform}.py`; `/health`, `/health/ready`, `/api/v1/auth/*`, `/api/v1/projects/*` |
| B3 | PostgreSQL schema + Alembic migrations | `backend/src/secassess/storage/orm.py`, `backend/alembic/versions/0001_initial_phase2.py`; `test_alembic_migration_upgrade_head` passes (`alembic upgrade head`) |
| B4 | Project isolation enforced | `test_auth_bootstrap_and_cross_project_isolation` verifies non-members receive `404` across project, engagements, models, events, and audit endpoints |
| B5 | Create & reopen project across restart | `test_assessment_wizard_scope_validation_and_persistence` disposes DB/app, rebuilds fresh `Platform`, logs in, and reopens pinned engagement |
| B6 | New Assessment wizard scope validation | Rejects loopback/private/metadata IPs, URL credentials, dot segments, and unauthorized external processing; pins SHA-256 digest |
| B7 | Model Gateway + deterministic mock provider + adapters | `backend/src/secassess/models/`; `test_model_gateway_mock_failures_and_secret_redaction` + `test_provider_adapters_with_mock_transport` (OpenAI, Anthropic, Gemini header-only key, Azure OpenAI, OpenAI-compatible, Ollama) |
| B8 | Backend-controlled encrypted secrets & redaction | Fernet ciphertext stored in `encrypted_secrets`; raw secret absent from DB ciphertext, API responses, test errors, events, and audit logs |
| B9 | Versioned Prompt/Skill/Tool/Agent registries & trust separation | Seeded `prompts/global_system.md`, `prompts/recon_agent_system.md`, `skills/{inventory,feature-mapping,evidence-review}/SKILL.md`; `PromptEnvelope` separates trusted system prompts from fenced untrusted data; tools mirror disabled governance catalog |
| B10 | Unauthorized registry edits denied | `test_registries_prompt_boundary_and_unauthorized_edits`: analyst gets `403` on create/review; admin cannot mutate tool catalog; agent principal rejected |
| B11 | Backend-driven task/status events & error handling | `tasks` & `task_events` tables, REST + SSE `/api/v1/projects/{id}/events/stream`, redacted JSON error handlers |
| B12 | Docker Compose development startup config | `docker-compose.yml`, `backend/Dockerfile`, `frontend/Dockerfile`, `infra/nginx.conf`, `.env.example` (internal-only Postgres network) |
| B13 | Safety state preserved | `workers_enabled=False`, `active_validation_enabled=False`, all capabilities disabled, Phase 1 tests 148/148 still pass |
