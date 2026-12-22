# Phase handoff

## Current phase: 3 (Recon Agent & Browser Workspace): **checkpoint passed** (Docker/PostgreSQL host blocker carried over)
Date: 2026-12-22. **Stop at the Phase 3 checkpoint. Do not start Phase 4 without owner approval.**

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **200 passed** (154 Phase 1–2 + 45 Phase 3 + 1 new boundary test) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 69 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `alembic upgrade head` / `downgrade 0001_initial_phase2` (SQLite) | `0002_phase3_recon` creates/drops its 3 tables |
| `backend\.venv\Scripts\python.exe backend\scripts\phase3_demo.py` | real Chromium: import ok, login+MFA, open redirect blocked, 429 backoff, 69 observations, integrity ok |

Playwright acceptance tests ran against **real Chromium** (Playwright 1.66.1, headless
shell 161.0.8219.4). Criteria C1–C18 are mapped to evidence in `docs/acceptance/phase-3.md`.

### Delivered in Phase 3
- **ADRs 015–019** (`docs/decisions.md`): Phase 3 scope and safety state; Playwright/socket
  confined to `secassess/workers/`; session-scoped browser authorization with per-request
  re-checks; stable observation ids with audit-anchored tamper evidence; resolved-IP
  pre-check as interim egress control.
- **Recon Agent** (`secassess/recon/`): 7 selectable network-free modules (domain/subdomain,
  service/port, HTTP metadata, technology + security headers, content/endpoints, JS/API
  references, WAF/rate-limit indicators); import formats `records_json`, `lines`,
  `services_csv`, `har`. Inputs: approved passive-source exports, inventory exports, analyst
  observations, and lab fixtures (isolated lab only). Imports run as `inventory.import` via
  policy and the gate. Staged input is re-hashed in the handler, and cancellation persists
  nothing. `propose_followups` emits agent `ActionRequest`s that always need approval.
- **Observations** (`contracts/recon.py`): stable ids, provenance (decision, task,
  capability, tool + version, source digest), scope status, confidence, evidence refs,
  limitations, `authorized_target=False`, `trust="untrusted"`.
- **Browser workspace** (`secassess/browser/`, `secassess/workers/playwright_driver.py`):
  human-approved session open, one fresh context per session/test role, and a per-request
  guard. Every redirect hop is re-checked; the driver never lets Chromium follow a 3xx
  natively, because natively followed hops bypass Playwright routing (verified). The
  workspace blocks WebSockets, service workers and downloads, respects 429/WAF backoff,
  enforces the per-request budget, and resolves IPs in production. Expiry covers TTL, idle
  TTL, approval expiry and app-session expiry detection. Contexts close on
  logout/cancel/kill switch. Credentials go through `SecretRef`. Capture is
  schema/metadata only.
- **Evidence & persistence**: `EvidenceRecorder` gains pluggable `BlobStore` and
  `EvidenceIndex`. DB implementations are in `storage/recon_repositories.py`, plus Alembic
  `0002_phase3_recon`. `ObservationRecorder.verify` checks the record digest, audit anchor,
  evidence anchor and blob bytes.
- **API** (`api/recon_routes.py`): admin capability enablement (wires handlers; audited),
  recon modules/imports/observations/verify/evidence, and browser credentials (vault),
  session requests/approve/open, navigate/fill/click/snapshot/authenticated/logout.
- **Lab fixture & demo**: `secassess/labs/demo_fixture.py` (login + MFA, two roles, JSON
  API, JS refs, open redirect, excluded `/admin`, 429, WAF block, WebSocket page) and
  `backend/scripts/phase3_demo.py` (`--manual` = headed, analyst drives the browser).

### Changes to earlier-phase code (all additive or bug fixes; no control weakened)
- `storage/audit_sink.py`: details are normalised to JSON-safe values **before** hashing.
  This fixed a latent Phase 1/2 bug: `ApprovalService` audit details contained a raw
  `datetime`, which crashed the durable audit log on the first approval. `approvals.py`
  now writes `expires_at` as ISO text.
- `tests/test_api_and_boundaries.py`: `playwright`/`socket` moved from "forbidden
  everywhere" to "forbidden outside `secassess/workers/`" per ADR-016. A new test asserts
  workers are only imported lazily and that recon/browser never depend on api/storage.
- `policy/scope.py`: added public `host_matches` (no behaviour change).
  `contracts/audit.py`: new audit actions.

### Shipped safety state
- `PolicyConfig.workers_enabled = False` by default; opt in with `SECASSESS_WORKERS_ENABLED=true`.
- `PolicyConfig.active_validation_enabled = False`; no active-validation capability exists.
- All capabilities start disabled; an admin enables each via the API (not persisted:
  restart fails closed).
- The browser driver is off unless `SECASSESS_BROWSER_DRIVER=playwright`.

### Open items / blockers
1. **Docker & PostgreSQL not installed** on this workstation (carried over). Phase 3
   tables use portable types and are tested on SQLite only. `backend/Dockerfile` does
   not install the `browser` extra or Chromium yet.
2. **Egress proxy not delivered.** The resolved-IP check is TOCTOU-limited (ADR-019). A
   pinned-IP egress proxy with per-host rate limits is required before production
   browser use at scale.
3. **`mapping.http_fetch` has no handler** (enable endpoint returns 409 for it).
4. **No UI** for recon/browser yet; the workspace is driven via API, the demo script, or
   headed mode. In headed mode, page *forms* are captured on analyst actions/snapshots;
   requests are always captured and audited.
5. Browser sessions, pending session requests and capability enablement are in memory
   (lost on restart by design). Audit anchors scan the full chain on verify (O(n)).
6. Carried over: uv trampoline path notice (use `.venv\Scripts\python.exe -m ...`),
   missing original source documents (ADR-001), Starlette `httpx2` deprecation warning.

### Next phase (4), once approved
Per `docs/roadmap.md`: LangGraph planner proposing `ActionRequest`s from observations
(via `ReconAgent.propose_followups` semantics), prompt review workflow, redacted opt-in
tracing, React UI for approvals, evidence, browser sessions and the mapping graph. Also
schedule the egress proxy and live PostgreSQL/Docker verification.
