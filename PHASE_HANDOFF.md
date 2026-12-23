# Phase handoff

## Current phase: 9 (Enterprise Security, Evaluations & Deployment): **release candidate; production readiness NOT claimed**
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
