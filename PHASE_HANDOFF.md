# Phase handoff

## Current phase: 8 (Integrated Dashboard, Demo & Word Reports): **checkpoint passed**
Date: 2026-12-23. **Stop at the Phase 8 checkpoint. Do not start Phase 9 (isolated lab
validation) without owner approval.**

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **294 passed** (282 Phase 1–7 + 12 Phase 8) |
| `backend\.venv\Scripts\python.exe -m mypy` (in `backend/`) | `Success: no issues found in 119 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `npm --prefix frontend run build` | OK |
| Alembic `0007_phase8_reports` (SQLite) | upgrade, downgrade, upgrade OK |
| `scripts/demo_lab.py run --fresh` (real Chromium 161) | completed; DOCX reopened with python-docx and validated: OK |

Criteria H1–H16, the clean-start run and the issues fixed are in
`docs/acceptance/phase-8.md`. Running the demo and the actual-versus-simulated breakdown
are in `DEMO_GUIDE.md`.

### Delivered in Phase 8
- **Word reports** (`secassess/reporting/`, ADR-042):
  - Generated as the approved `report.docx` action (admin-enabled, human analyst,
    `reporting` category), from stored records only.
  - **Sections:** scope and authorization, methodology (capabilities actually executed,
    reviewed prompts/skills), executive summary, feature map, coverage, reviewed findings
    (evidence references with SHA-256, risk rationale, remediation, retest status, auditor
    and reviewer, limitations), unconfirmed observations, assessment limitations.
  - All text is redacted, and simulated targets are labelled.
  - Validated against the model before storage; audited `report.generated`.
  - The `validate` endpoint detects drift against current records.
  - **API:** generate, list, download (DOCX media type), validate.
- **Role management** (`api/admin_routes.py`, ADR-043): admin-only, audited, no
  self-change. Effective roles are token ∩ stored roles, so revocation is immediate. This
  resolves Phase 7 open item 4.
- **Engagement overview endpoint:** observations by scope, evidence, features, coverage,
  candidates by state, findings by severity, runs, sessions and reports.
- **Demo lab** (ADR-044):
  - The fixture adds password reset, admin views and an object API with deterministic
    per-role access, plus `FixtureState.reset()`.
  - Feature, auth and role ground truth.
  - `labs/demo_workflow.py` runs the complete workflow through the HTTP API as admin,
    analyst, approver and reviewer.
  - `scripts/demo_lab.py` provides `run --fresh` / `serve` / `--fake-browser`.
- **Nethric dashboard** (ADR-045):
  - Near-black, venom green `#00E5A0` and violet `#7D5CFF`.
  - **Navigation:** Overview, Projects, Recon, Browser Workspace, Application Map,
    Knowledge Hub, Prompts & Skills, Test Cases, Agent Control Center, Findings,
    Evidence, Audit, Reports, Settings (capabilities, people & roles, models).
  - Record-kind badges and legend; loading, empty and error states; live backend data
    only.
- **Docs:** `DEMO_GUIDE.md`, ADR-042…046, `docs/acceptance/phase-8.md`, architecture §11,
  security boundaries §1.9, roadmap, README, and screenshots in `docs/demo/`.

### Changes to earlier-phase code
- `workers/playwright_driver.py`: fixed a race in redirect settling that added a 15 s
  stall per redirect on fast servers. Each hop is still guard-checked; Phase 3
  real-Chromium tests pass.
- `storage/db.py`: file-backed SQLite now uses `journal_mode=WAL` and
  `synchronous=FULL` (ADR-046).
- `api/app.py`: `current_user` intersects token roles with stored roles.
- `api/recon_routes.py`: the enable endpoint installs the `report.docx` handler; the
  error text for capabilities without a handler is now generic.
- `labs/demo_fixture.py` / `demo_fixture_truth.py`: new routes; Phase 8 truth is kept
  separate from the Phase 4 table.
- `tests/test_phase3_api.py`: the "no handler" example became `mapping.http_fetch`
  (`report.docx` now has a handler).
- `storage/repositories.py`: `UserRepository.set_roles` / `list_all`.
- `frontend/`: new App shell and views; `tailwind.config.js` palette; preview proxy in
  `vite.config.ts`; rebranded sign-in screen.

### Shipped safety state (unchanged)
- Workers disabled by default; active validation off and absent; every capability
  (including `report.docx`) starts disabled.
- The demo's permissive configuration exists only in `scripts/demo_lab.py` and the tests.
- No component confirms a finding without verify → independent audit → different human
  reviewer; reports include only confirmed findings.

### Open items / blockers
1. **The demo is scripted.** Human decisions in the demo are made by the script through
   the real API; the agents are rule-based and no LLM is called (see `DEMO_GUIDE.md`).
2. **Browser sessions are in memory.** They are lost on restart; captures persist.
3. **Report format checks.** The report was verified with python-docx (reopen and
   content validation), not in Microsoft Word itself.
4. **Demo runtime.** About 5 minutes with real Chromium on this workstation, because
   SQLite on the D: volume is slow even in WAL mode. `--fake-browser` is faster.
5. **Unused component.** `frontend/src/components/EventsAuditView.tsx` (task events) is no
   longer in the navigation; the Audit view replaces it. It can be removed or merged
   later.
6. **Stale dev server.** A Vite dev server (PID 21172, started before this phase's Tailwind
   change) was still listening on :5173 during the visual check and served stale CSS.
   Screenshots were taken from `vite preview` of the production build instead. Restart
   `npm run dev` after palette changes.
7. **Carried over:**
   - live PostgreSQL, pgvector, Neo4j, OCR and Docker;
   - egress proxy;
   - `mapping.http_fetch` handler;
   - PostgreSQL LangGraph checkpointer;
   - model-backed specialists;
   - sufficiency table coverage;
   - wave execution model;
   - uv trampoline notice;
   - missing original source documents (ADR-001);
   - Starlette `httpx2` deprecation warning.

### Next phase (9), once approved
Isolated lab validation (per `docs/roadmap.md`): a network-isolated lab environment
definition, `ACTIVE_VALIDATION` capabilities under ADR with lab-only enablement, and proof
that lab capabilities cannot reach non-lab hosts.
