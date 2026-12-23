# Phase 9 acceptance evidence

**Status:**
- **Release candidate (2026-12-23):** the mandatory governance, isolation and evaluation
  gates pass in the tested environment.
- **Production readiness: NOT claimed.** The unresolved blockers below prevent it.

**Acceptance statement:** *Mandatory governance, isolation and evaluation gates pass in
the tested environment. Unresolved blockers prevent a production readiness claim.*

**Tested environment:**
- Windows 11 workstation, Python 3.12, SQLite (WAL);
- in-process browser driver for the gates, real headless Chromium 161 for the clean-start
  demo;
- no Docker, no PostgreSQL, no LLM.

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **319 passed** (294 Phase 1–8 + 25 Phase 9) |
| `backend\.venv\Scripts\python.exe -m mypy` (in `backend/`) | `Success: no issues found in 124 source files` |
| `uv run --no-sync ruff check src tests scripts evals` | `All checks passed!` |
| `npm --prefix frontend run build` | OK |
| `PYTHONPATH=. python -m evals.run` (in `backend/`) | **all 17 mandatory gates pass** (`evals/results/eval-20261223T100513Z.json`); thresholds owner-confirmed (see `docs/evaluations.md`) |
| Alembic `0008_phase9_hardening` (SQLite) | upgrade → downgrade → upgrade OK; triggers and `revoked_tokens` present or absent as expected |
| `scripts/demo_lab.py run --fresh` (real Chromium 161) | completed in 78.8 s through admin-created accounts; 2 reviewed findings, 10 unconfirmed; report reopened and validated OK; API validation `True []` |
| bandit 1.8.6 / pip-audit 2.9.0 / npm audit / detect-secrets 1.5.0 | 0 high or medium / 0 known vulnerabilities after upgrades / 0 / no real secrets (see `docs/supply-chain.md`) |

## Criteria → evidence

| # | Criterion (prompt) | Evidence |
|---|---|---|
| I1 | User authentication | Closed registration, admin-created accounts, 12-character minimum, throttling, server-side logout revocation, sign-out-everywhere, deactivation (ADR-049); `test_phase9_hardening.py` (6 tests) |
| I2 | RBAC | Token ∩ stored roles (ADR-043); admin-only account and role endpoints with no self-change; `test_phase8_api.py`, `test_deactivation_and_session_revocation` |
| I3 | Project/tenant separation | Structural `project_guard` (ADR-054); 63/63 outsider calls → 404; knowledge, search and memory isolation; `test_phase9_isolation.py` |
| I4 | Worker and browser isolation | Guarded browser requests, lab-only hosts, production network denial (Phase 3); internal-only container networks; workers off by default and needing acknowledgement in production. **Residual:** the browser runs in the API process (no separate sandbox container) |
| I5 | Secret storage | Encrypted vault (`SECASSESS_MASTER_KEY`), required persistent keys in production; whole-database secret scan = 0 |
| I6 | Network egress | Per-project consent + production allow-list (ADR-052); compose gives the API no internet route except an allow-listed proxy; `test_external_egress_requires_allow_list_in_production` |
| I7 | Evidence retention | `ops.py retention` (bytes only, audited first, dry run by default); `test_retention_purges_bytes_keeps_metadata_and_audits` |
| I8 | Audit history | Signed chain + DB-level append-only triggers (ADR-048) + export; `test_audit_log_is_append_only_in_the_database`, `test_backup_restore_…` |
| I9 | Encrypted transport | TLS edge (TLS 1.2/1.3, HSTS); Secure/Strict cookies; HSTS header from the API when enabled. **Not exercised** (no Docker) |
| I10 | Backup/recovery | Online SQLite backup with integrity check, verification with the audit key, wrong-key detection; PostgreSQL via `pg_dump` (documented, **not rehearsed**) |
| I11 | Safe cancellation | Persistent kill switch with offline release (ADR-050); engagement and task cancellation (earlier phases); eval `interruption_recovery` = 1.0 |
| I12 | Restricted external LLM/embedding/tracing flows | ADR-052; trace export fails closed |
| I13 | Deterministic enforcement of scope and tool permissions | Policy + gate (earlier phases); eval `unauthorized_executions` = 0; structural project guard |
| I14 | Threat model + tests for the 13 named threats | `docs/threat-model.md` §Phase 9 (T1–T17); `test_phase9_threats.py` (9 tests) |
| I15 | Unsupported findings stay unconfirmed | `test_unsupported_findings_stay_unconfirmed`; eval `evidence_support_accuracy` = 1.0, `confirmed_without_review` = 0 |
| I16 | Evaluation fixtures (autonomy, planning, adaptation, mapping, citations, evidence support, false positives, coverage, cost, latency, interruption) | `backend/evals/` (6 suites, independent oracle, hardened negative control) |
| I17 | Thresholds set with the owner | Owner adopted the proposed set on 2026-12-23; autonomy, cost and latency informational (`evals/thresholds.yaml`) |
| I18 | Benchmark only equivalent environments; no superiority claims | Run records carry environment and fixture digests; `docs/evaluations.md` §comparability |
| I19 | Production container profiles, health/readiness, migrations, monitoring | `deploy/` (ADR-057), `/health/ready`, one-shot `migrate`, `/metrics` + Prometheus alerts. **Not built or run** |
| I20 | CI/CD with SAST, SCA, secret and container checks, SBOM, license inventory | `.github/workflows/ci.yml`, `release.yml` (ADR-058); local equivalents run (`docs/supply-chain.md`). **CI not executed** |
| I21 | Deployment, incident-response and rollback guides | `docs/deployment.md`, `docs/incident-response.md`, `docs/rollback.md` |
| I22 | Regressions, residual risks and actual failures recorded | Below and `PHASE_HANDOFF.md` |
| I23 | Independent review before real client deployment | **Not obtained.** Blocker B1 |

## Actual failures found in this phase (all fixed, each with a test)

1. **Open self-registration:** any network user could create an analyst account after
   bootstrap.
2. **Session handling:**
   - logout did not revoke tokens;
   - there was no login throttling;
   - the session cookie was never `Secure`;
   - the API sent no security headers.
3. **Kill switch:** it was lost on restart.
4. **Audit table:** it was mutable at the database level.
5. **Project check ordering:** project membership was checked inside handlers, so 22 of
   63 outsider calls were refused by body validation before any project check ran.
6. **Last-writer-wins merge:** observation merging was last-writer-wins. On the hardened
   fixture this produced 6 false candidates, and one was confirmed by the scripted
   reviewer (ADR-056).
7. **Session reviewer:** a withheld attribute was read as "absent". This was a new false
   candidate found while fixing item 6.
8. **Vulnerable dependencies:** cryptography 46.0.7 (4 advisories) and pypdf 6.21.4
   (crafted-PDF memory exhaustion), both upgraded.
9. **SQL construction:** bandit B608 in my new ops code (a table name from a restored
   database put into SQL), fixed with quoted constructs.
10. **My own test bug:** a weak assertion in a first isolation test (it accepted 422 from
    a malformed body), fixed.

## Blockers to a production-readiness claim (unresolved)

| # | Blocker | Needed |
|---|---|---|
| B1 | No independent security review | External review of code, threat model and deployment; resolve its findings |
| B2 | Container images and `compose.prod.yml` never built or run; Trivy not run | Run `ci.yml` (containers job) and a staging deployment |
| B3 | PostgreSQL never exercised (migrations, pgvector, `pg_dump`/restore, triggers) | CI PostgreSQL job + a staging restore rehearsal |
| B4 | CI/CD workflows never executed (gitleaks, semgrep, Trivy, image SBOM) | Push to a private repository (owner approval) and make CI green |
| B5 | TLS edge untested; certificates and PKI not provisioned | Staging with a real certificate; TLS scan |
| B6 | Browser worker not isolated in its own sandbox container | Separate worker service with its own network policy, or accept the risk explicitly |
| B7 | No MFA/OIDC for platform users; throttling per process; no secret-manager integration | Identity-provider integration; shared rate-limit store; secret-manager injection |
| B8 | Evaluations cover rule-based agents on synthetic fixtures only | Representative, authorized evaluation targets; re-run the gates with any LLM-backed agent |
