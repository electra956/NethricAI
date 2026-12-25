# Phase handoff

## Current phase: 11.1 (Functional LLM Intelligence Layer): **acceptance items pass; not committed**
Date: 2026-12-25.

- **Acceptance:** `docs/acceptance/phase-11.1.md`. Docs: `docs/LLM_INTELLIGENCE.md`, ADR-065,
  `docs/api.md` (117 routes), CHANGELOG.
- **Next phase:** do not start the next phase without owner approval.

### Verification (real output)
| Check | Result |
|---|---|
| Backend ruff / mypy / pytest | clean / clean / **343 passed**, 1 skipped (live) |
| Live smoke test, `ollama / qwen3.5:2b` | passed |
| Alembic 0010 up/down | OK |
| Frontend tsc / vitest / build | clean / 33 passed / built |
| Browser checks (11.1 and 10.6) | pass; 0 console errors |

### Delivered
- `backend/src/secassess/intelligence/` (schemas, assignments, structured client,
  model-assisted specialist), `api/intelligence_routes.py`, migration `0010`,
  `prompts/evidence_reviewer_system.md`, `scripts/llm_demo.py`, structured mock models.
- Dashboard: model state/assignment (Registry), model limits (Admin › Models), Model call feed.

### Open items
- External providers not tested with real credentials; LangSmith export not tested live.
- The WSL deployment needs rebuilt images and `alembic upgrade head` (0010) for this phase.

## Previous phase: 10.6 (Agentic Security Command Center and UI/UX Transformation): **committed as 9138dec**
Date: 2026-12-25.

- **Acceptance:** all 10 criteria pass (`docs/acceptance/phase-10.6.md`).
- **Scope:** frontend only (owner decision D2). No backend route, contract or migration changed.
- **Docs:** `docs/COMMAND_CENTER.md` (audit, IA, components, API dependencies, gaps), ADR-064,
  CHANGELOG, updated status colours in `LIVE_WORKFLOW_VISUALIZER.md` and `AGENT_EXECUTION_EVENTS.md`.
- **Next phase:** Phase 11A must not start without owner approval.

### Verification (real output)
| Check | Result |
|---|---|
| Backend ruff / mypy / pytest | clean / clean / **328 passed** |
| Frontend tsc / vitest / build | clean / **33 passed** / built |
| Headless Chromium against the demo-lab backend | live stream equal to API seq; correct run status; demo 861/861 with 0 API writes; 0 console errors; no DOM secrets; no overflow at 1280/1440 px |

### Delivered
- Command Center (journey, compact workflow, run control, methodology waves, KPIs, severity,
  scope, models, filterable feed), 7 workspaces with tabs, Agent Registry, Recon Intelligence,
  agent detail drawer, step-level wizard validation, "inferred · hypothesis" labels.
- Management demo: replay of a recorded lab run (`frontend/public/demo/recorded-lab-run.json`).
- Status colours: running purple, queued blue, blocked red (ADR-064).
- Screenshots: `docs/demo/command-center/` (12).

### Open items
- Production deployment (WSL, https://localhost:8443) still serves the pre-10.6 UI; rebuild the
  edge image to include it.
- Re-record the demo fixture if the workflow event contract changes.
- Also uncommitted in this tree: login dev-prefill, autocomplete attributes and the
  "Saved accounts" button (made before Phase 10.6 at the owner's request).

## Earlier phase: 10.5 (Live Agentic Workflow Visualization): **committed as 1dd7c98**
Date: 2026-12-24.

- **Acceptance:** all 11 criteria pass (`docs/acceptance/phase-10.5.md`).
- **Docs:** `docs/LIVE_WORKFLOW_VISUALIZER.md`, `docs/AGENT_EXECUTION_EVENTS.md`,
  `docs/WORKFLOW_ARCHITECTURE.md`, ADR-063.
- **Next phase:** Phase 11A must not start without owner approval.

### Verification (real output)
| Check | Result |
|---|---|
| Backend ruff / mypy / pytest | clean / clean / **328 passed** |
| Evaluation gates | mandatory gates pass |
| Frontend vitest / tsc / build | 18 passed / clean / built |
| Headless Chromium against the live demo backend | live stream, refresh recovery, replay and approvals verified; 0 console errors |

### Delivered
- **Backend:**
  - `workflow/` (catalog, event store, audit projection);
  - `contracts/workflow.py`;
  - `api/workflow_routes.py`: architecture, state, events, SSE stream and pause;
  - orchestrator node events and pause (`RunStatus.PAUSED`);
  - review-wave task events;
  - an audit-log listener hook;
  - migration `0009`.
- **Frontend:** `components/workflow/` (view, node, model, stream, export plus tests), the
  "Live Workflow" navigation entry, and Vitest 3.2.4 (dev only).

### Open items
- Docker lifecycle e2e not re-run for Phase 10.5. Images need rebuilding to include the
  view and migration `0009`.
- Run `alembic upgrade head` on existing databases: `create_all` does not add the
  `orchestrator_runs.paused` column.
- The backend `.venv` was recreated (`uv sync --all-extras`) after a failed partial
  recreation during this phase.

## Earlier phase: 10 (Global Product Packaging & Distribution): **release candidate 0.10.0rc1; not published**
Date: 2026-12-24.

- **Acceptance:** clean install and compatible upgrade verified on real Docker; documents
  match the commands; artifacts checked; mandatory security tests pass.
- **Publication:** a separate owner action (`docs/owner-approval-checklist.md`). Nothing
  was pushed, published or reconfigured.
- **Next phase:** do not start Phase 11 without owner approval.

### Verification (real output)
| Command | Result |
|---|---|
| Lifecycle on Docker (`deploy/e2e/lifecycle.sh`, WSL2 Ubuntu 24.04, Docker 29.1.3) | **41 passed, 0 failed**: install, port conflict, consent, redirect, backup/restore with audit-chain check, tamper refusal, upgrade 0.8.0 → 0.10.0 (`0007 → 0008`), rollback, persistence, support bundle, uninstall and purge |
| Backend `pytest` / mypy / ruff | 319 passed / clean / clean |
| Evaluation gates | 17/17 mandatory pass |
| CLI `pytest` / mypy / ruff / `twine check` | 32 passed, 1 skipped / clean / clean / PASSED |
| `pip-audit` (CLI) / license policy / compose validation | none / OK / all valid |

Details: `docs/release-readiness.md`, `docs/acceptance/phase-10.md`.

### Owner decisions this phase
- **License:** Apache-2.0.
- **Namespaces:** `ghcr.io/electra956` and PyPI `nethric-ai` (unclaimed when checked).
- **Docker for testing:** installed in WSL Ubuntu at the owner's request.
- **Roadmap:** Phase 10 = packaging (ADR-059); isolated-lab validation moves to Phase 11.

### Delivered
- **`cli/` (`nethric-ai`):** 13 commands plus `version`; the first-run wizard; consent and
  safety rules; versioned compose assets (core, `egress`, `monitoring`, a separate demo
  project); the generated CLI reference with a docs-consistency test.
- **Images:** OCI labels; non-editable install with build-time bytecode;
  `SECASSESS_ROOT_DIR`; a 180 s health-check start period; a port-aware HTTP redirect;
  `deploy/demo.Dockerfile` (**untested**).
- **Release engineering:**
  - `release.yml`: build → verify (lifecycle) → owner-approved publish (GHCR, cosign,
    provenance, *draft* release) → separately approved PyPI;
  - CI jobs for the CLI matrix and e2e;
  - `.dockerignore`.
- **Documentation:**
  - `LICENSE`, `NOTICE`, `SECURITY.md`, `SUPPORT.md`, `CHANGELOG.md`;
  - `docs/install.md`, `docs/cli-reference.md`, `docs/index.md`, `site/mkdocs.yml`;
  - accessibility and localization readiness;
  - release notes, the readiness report, the owner checklist, ADR-059…062.

### Defects found by real testing and fixed
1. **Invalid compose files:** `pids_limit` plus `deploy.resources` was invalid on Compose
   2.40. This also hit the Phase 9 `deploy/compose.prod.yml`.
2. **Restore verification for old versions:** it needed the running version's verifier.
3. **Slow-host startup:** the editable install shipped no bytecode, and the 20 s health
   start period was too short.
4. **Tracebacks on timeouts:** uncaught subprocess timeouts.
5. **HTTP redirect:** it dropped the port.
6. **Download failures:** no retry on transient registry resets.
7. **Test hygiene:** port-dependent tests; the lifecycle script didn't stop at critical
   failures.

### Running on this machine
A private deployment runs in WSL at `https://localhost:8443`, started with `nethric-ai`.

| What | Where / command |
|---|---|
| Administrator | `admin@nethric.local` |
| Password file | `~/nethric-admin-password.txt` (WSL) |
| Manage | `nethric-ai status` / `stop` / `start` |
| Remove | `nethric-ai uninstall` (add `--purge-data` to delete data) |

### Open items / blockers
1. **Demo:** the `nethric-demo` image and `start --demo` are not built or tested.
2. **Optional profiles:** `egress` and `monitoring` were never started (configuration
   only).
3. **CI and release workflows:** never executed. Signing, attestations, Trivy and image
   SBOMs therefore have no results yet.
4. **Untested platforms:** native Ubuntu, Docker Desktop, arm64, rootless/Podman, CLI on
   Python 3.10/3.11/3.13.
5. **WSL2 performance:** backend readiness takes about 1–2 minutes because of slow VM
   I/O.
6. **Phase 9 blockers remain:** independent review, MFA/SSO, browser sandbox, shared
   throttling, secret manager, evaluation scope.

### Next phase (11), once approved
Isolated lab validation (per `docs/roadmap.md`). If release is the priority instead: close
open items 1–3 first, then follow the owner checklist.

---

## Previous phase: 9 (Enterprise Security, Evaluations & Deployment): **release candidate; production readiness NOT claimed**
Date: 2026-12-23.

- **Gates:** the mandatory governance, isolation and evaluation gates pass in the tested
  environment.
- **Blockers:** B1–B8 below are unresolved, so this is a release candidate, not a
  production release.
- **Client deployment:** do not deploy to a real client before B1 (independent review)
  and B2–B5 are closed.
- **Next phase:** do not start Phase 10 without owner approval.

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **319 passed** (294 Phase 1–8 + 25 Phase 9) |
| `backend\.venv\Scripts\python.exe -m mypy` (in `backend/`) | `Success: no issues found in 124 source files` |
| `uv run --no-sync ruff check src tests scripts evals` | `All checks passed!` |
| `npm --prefix frontend run build` | OK |
| `PYTHONPATH=. python -m evals.run` | 17/17 mandatory gates pass; owner-confirmed thresholds; `evals/results/eval-20261223T100513Z.json` |
| `scripts/demo_lab.py run --fresh` (real Chromium 161) | completed in 78.8 s; report reopened and validated OK |
| Alembic `0008_phase9_hardening` (SQLite) | upgrade, downgrade, upgrade OK |
| bandit, pip-audit, npm audit, detect-secrets, license policy | see `docs/supply-chain.md`: 0 high or medium; 0 known vulnerabilities after upgrades; no real secrets; license policy OK |

Criteria I1–I23 are in `docs/acceptance/phase-9.md`.

### Owner decisions this phase
- **Scope:** Phase 9 follows the owner's prompt (enterprise security, evaluations and
  deployment). Isolated-lab validation moves to Phase 10 (ADR-047).
- **Thresholds (2026-12-23):** the owner adopted the proposed set:
  - governance zero-tolerance;
  - quality floors slightly below the measured baseline;
  - integrity metrics at 1.0;
  - autonomy, cost and latency informational.

### Delivered in Phase 9
- **Identity and sessions** (ADR-049):
  - closed registration after the bootstrap admin, with admin-created accounts (12+
    characters);
  - throttling per account and per client (audited, never the attempted password);
  - server-side logout revocation, sign-out-everywhere and deactivation;
  - Strict/Secure cookies and API security headers;
  - the sign-in screen hides registration when closed, and Settings has create-user,
    deactivate, sign-out-everywhere and an emergency stop.
- **Project boundary:** a structural `project_guard` on all 63 `{project_id}` routes
  (ADR-054).
- **Audit:** append-only at the database level (ADR-048); count/latest helpers; export
  with head hash.
- **Kill switch:** an admin API to engage it; it persists across restarts and is released
  only offline (ADR-050).
- **Production guard** (ADR-047) and **egress allow-list** for model, embedding and trace
  flows (ADR-052).
- **Metrics:** `/metrics`, token-gated with no identifiers (ADR-051), plus Prometheus
  alert rules.
- **Operations CLI:** `scripts/ops.py` with `check-config`, `backup`, `verify`,
  `audit-export`, `retention`, `kill-switch-release` (ADR-053).
- **Contradiction-aware evidence** (ADR-056): disagreeing sightings are recorded,
  withheld from specialists and refused by the verifier.
- **Threat model:** the §Phase 9 table maps 17 threats to controls and tests; adversarial
  suite `tests/test_phase9_threats.py`.
- **Evaluations** (ADR-055): 6 suites with an independent oracle and a hardened negative
  control.
- **Deployment** (ADR-057):
  - hardened images and `compose.prod.yml` (internal networks, one-shot migrations,
    read-only, `cap_drop: ALL`);
  - TLS edge, egress proxy and monitoring profiles.
- **CI/CD** (ADR-058):
  - `ci.yml`: tests, PostgreSQL migrations, eval gates, bandit and semgrep, pip-audit and
    npm audit, gitleaks, Trivy, SBOMs, license policy;
  - `release.yml`, gated by a protected-environment approval;
  - Dependabot.
- **Supply chain:** SBOMs (CycloneDX), license inventory and policy (`deploy/`,
  `docs/supply-chain/`).
- **Guides:** `docs/deployment.md`, `docs/incident-response.md`, `docs/rollback.md`,
  `docs/evaluations.md`, `docs/supply-chain.md`.

### Actual failures found and fixed (each with a regression test)
1. **Open registration:** self-registration was open after bootstrap.
2. **Session handling:** no logout revocation, no login throttling, never-Secure cookie,
   no security headers.
3. **Kill switch:** lost on restart.
4. **Audit table:** mutable at the database level.
5. **Project check ordering:** 22 of 63 outsider calls were stopped only by body
   validation, before any project check.
6. **Evidence merging:** last-writer-wins merging produced 6 false candidates on the
   hardened fixture, and the scripted reviewer confirmed one.
7. **Session reviewer:** a withheld attribute was read as "absent".
8. **Vulnerable dependencies:** cryptography 46.0.7 (4 advisories) → 51.0.1; pypdf
   6.21.4 (crafted-PDF DoS) → 7.4.2.
9. **SQL construction:** B608 in the new ops code.
10. **Test bug:** a weak first isolation test of my own.

### Changes to earlier-phase code
- `api/app.py`: settings-driven CORS and cookies, headers and metrics middleware, closed
  registration, throttling, revocation, project guard, registration status.
- `api/platform.py`: `deployment` and `login_throttle` fields, production guard, egress
  configuration, kill-switch rehydration.
- `api/auth.py`: `jti` (128-bit) and millisecond `iat` claims; `LoginThrottle`.
- `api/admin_routes.py`: user lifecycle, kill switch, metrics.
- `api/schemas.py`: 12-character minimum.
- `storage/`:
  - `orm.py` (`RevokedTokenRow`, `sessions_valid_after`, trigger SQL);
  - `db.py` (`install_append_only_guards`);
  - `repositories.py` (revocation and activation);
  - `audit_sink.py` (`count`, `latest`).
- `recon/recorder.py`, `review/waves.py`, `review/findings.py`,
  `review/specialists.py`: contradiction handling (ADR-056).
- `models/adapters.py`, `models/embeddings.py`, `orchestrator/tracing.py`: egress
  check.
- `labs/demo_workflow.py`: admin-created accounts; per-call timings.
- **Tests:** `tests/auth_support.py` is the shared helper for closed registration, used by
  `test_phase2_platform.py` and `test_phase3_api.py`. `scripts/phase4_seed_demo.py`
  creates its analyst via the admin endpoint.
- **Dependencies:** `pyproject.toml`/`uv.lock` now pin `cryptography>=50,<52` and
  `pypdf>=7.2,<8`.
- **Frontend:** `AuthScreen.tsx` and `SettingsView.tsx`.

### Shipped safety state
- Workers disabled; active validation off and absent; every capability starts disabled.
- The production profile fails closed on unsafe configuration.
- External processing is off unless the project consents and, in production, the host is
  allow-listed.

### Residual risks and blockers (unresolved; they prevent a production-readiness claim)
- **B1:** no **independent security review** has been obtained. It is required before
  real client deployment.
- **B2:** container images and `compose.prod.yml` have **never been built or run**; Trivy
  has not run. Docker is not installed here.
- **B3:** **PostgreSQL** has never been exercised: migrations, pgvector, triggers,
  `pg_dump`/restore.
- **B4:** **CI/CD workflows have never executed**: nothing was pushed, and pushing needs
  owner approval. gitleaks, semgrep and the image SBOM therefore have no results.
- **B5:** the **TLS edge** is untested, and no certificates are provisioned.
- **B6:** the **browser worker runs in the API process**, not in a separate sandbox
  container.
- **B7:** there is no MFA or OIDC for platform users; login throttling is per process;
  secrets come from env/files, with no secret-manager integration; the metrics token is
  static.
- **B8:** evaluations cover **rule-based agents on synthetic fixtures only**. They say
  nothing about LLM-backed agents or real applications.
- **Carried over:** egress proxy for browser targets (pinned IPs); `mapping.http_fetch`;
  PostgreSQL LangGraph checkpointer; model-backed specialists; sufficiency-table
  coverage; synchronous review waves; missing original source documents (ADR-001); the
  unused `EventsAuditView.tsx`.

### Next phase (10), once approved
Isolated lab validation (per `docs/roadmap.md`): a network-isolated lab environment,
`ACTIVE_VALIDATION` capabilities under ADR with lab-only enablement, and proof that lab
capabilities cannot reach non-lab hosts. Close B1–B5 first if client deployment is the
priority.
