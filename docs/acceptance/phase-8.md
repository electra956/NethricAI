# Phase 8 acceptance evidence

Status: **Passed** (2026-12-23) on this workstation (Windows, SQLite; PostgreSQL/Docker
still not installed).

**Acceptance statement:** *End-to-end local demonstration succeeds, reviewed results
persist, coverage is accurate and Word export matches the source records.*

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **294 passed** in 128.7 s (282 Phase 1–7 + 12 Phase 8) |
| `backend\.venv\Scripts\python.exe -m mypy` (in `backend/`) | `Success: no issues found in 119 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `npm --prefix frontend run build` | `tsc -b && vite build` OK |
| Alembic `0007_phase8_reports` (SQLite) | upgrade → downgrade → upgrade OK |
| `uv run python scripts/demo_lab.py run --fresh` (real headless Chromium 161) | completed; report reopened and validated: **OK**; API validation `True []`; 312 s, re-run on the final code (after the role fix) 277 s with identical counts |

## Clean-start demonstration (real run)

`scripts/demo_lab.py run --fresh` deletes the demo directory and keys, starts the lab
fixture on `127.0.0.1:8765`, and drives the workflow through the HTTP API as four
people. The browser evidence came from real Chromium: 23 evidence items carry
`tool_version 0.1.0+playwright-chromium/161.0.8219.4`.

| Step | Result |
|---|---|
| Project + isolated-lab engagement (`/waf-test` excluded) | approved, pinned digest |
| Capabilities enabled by admin | `inventory.import`, `mapping.browser_snapshot`, `evidence.review`, `report.docx` |
| Recon import | completed, 11 observations |
| Browser sessions (user, admin), approved by a different person | 2 sessions; external open redirect blocked (`network_boundary`) |
| Application map | 13 features, 62 in-scope objectives |
| Knowledge | checklist uploaded, approved by reviewer, KG edges reviewed, assigned to orchestrator and 3 specialists |
| Orchestrator | `partial` (one follow-up deliberately rejected); 2 approved; adaptations `respect_protective_control`, `prioritise_objectives`, `await_reauthentication`; 12 recommendations cite reviewed sources |
| Review wave | 11/11 specialist tasks completed; 12 candidates |
| Audit / review | 3 accepted for review and 1 needs-more-evidence (admin); 2 confirmed LOW and 1 dismissed (reviewer) |
| Coverage | TC-AUTH-001 and TC-CFG-001 failed (evidence-backed); TC-AUTH-002 not applicable; 2/62 = 3.2% |
| Report | 2 reviewed findings, 10 unconfirmed listed separately, 39 KB DOCX, validated |

Dashboard screenshots of this state, taken with headless Chromium against the production
build, are in `docs/demo/`.

## Criteria → evidence

| # | Criterion | Evidence |
|---|---|---|
| H1 | Dashboard with Projects, Recon, Browser Workspace, Application Map, Knowledge Hub, Prompt/Skill Management, Test Cases, Agent Control Center, Findings, Evidence, Audit, Reports, Settings | `frontend/src/App.tsx`, `components/nethric/*`; all 13 views rendered with no error alerts against the demo state (screenshot run) |
| H2 | Nethric brand with accessible contrast | `tailwind.config.js` (venom `#00E5A0` on the `cyan` scale, violet `#7D5CFF`, near-black surfaces); ADR-045 |
| H3 | Actual backend status, agent progress, approvals, citations, coverage, audit timeline | Overview reads `/health/ready`, `/policy/status` and the engagement overview; Agent Control Center shows tasks, follow-up approvals, adaptations and cited recommendations; Test Cases show knowledge citations; Audit shows the signed timeline with chain verification |
| H4 | Clear empty/error states; observations, candidates, reviewed findings, limitations and simulated data distinguished | `kit.tsx` (`Guard`, `Empty`, `ErrorState`, `KindBadge`, `Legend`, `SimulatedBanner`) |
| H5 | Resettable isolated demo lab with login, reset-password, profile, API and admin views | `labs/demo_fixture.py` (`FixtureState.reset()`); `scripts/demo_lab.py run --fresh` |
| H6 | Deterministic role/feature ground truth and evidence fixtures | `labs/demo_fixture_truth.py`; `test_demo_lab_mapping_matches_ground_truth` (feature and auth accuracy and recall 1.0), `test_role_ground_truth_matches_fixture` (14 role/route statuses) |
| H7 | Complete approved workflow from project creation to report | `labs/demo_workflow.py`; `test_workflow_completes_end_to_end`; real Chromium run above |
| H8 | Real DOCX with all required sections | `reporting/docx_report.py`: scope, methodology, executive summary, feature map, coverage, reviewed findings (evidence refs, risk rationale, remediation, retest status), unconfirmed observations, limitations |
| H9 | Unconfirmed observations separated | `test_report_validates_and_matches_records`, `test_validation_rejects_tampered_or_leaky_documents` (a promoted candidate is detected) |
| H10 | Protected material redacted | Every string passes `redact_text`; demo passwords, session cookies and bearer tokens absent (`test_report_validates_and_matches_records`); secret-shaped text redacted (`test_validation_rejects_…`) |
| H11 | Report contents validated against stored records | Validation before storage (`ReportService.generate`); `GET …/validate` re-checks bytes against the audit anchor, the document against its model, and the model against current records; `test_drift_is_detected_after_records_change` |
| H12 | Reviewed results persist | `test_reviewed_results_persist_across_restart`: a rebuilt platform with the same DB and keys sees 2 confirmed + 1 dismissed, the same report, `valid` and `verify_all() == []` |
| H13 | Coverage accurate | `test_coverage_is_accurate`: independent recount of `(passed+failed)/(total−n/a)` equals the overview and the figure in the DOCX; every failed cell is evidence-backed |
| H14 | Report generation is an approved action only | `test_report_requires_enabled_capability_and_approved_category` (disabled → 409, non-admin enable → 403, category not approved → denied); `test_report_generation_download_isolation` (cross-project 404) |
| H15 | Role management for separation of duties | `test_role_management_is_admin_only_and_audited`, `test_role_revocation_applies_to_existing_tokens` |
| H16 | Actual vs simulated documented | `DEMO_GUIDE.md` |

## Problems found and fixed during this phase

- **Playwright redirect settle race (pre-existing, Phase 3 driver):** `_settle` read the
  page URL after a fast loopback redirect had already happened, then waited out the 15 s
  navigation timeout on every redirect.
  - **Fix:** the redirect page's own URL is now recorded, and a guard-blocked hop ends the
    wait. Each hop is still checked by the guard.
  - **Tests:** the Phase 3 real-Chromium tests pass.
- **Slow SQLite commits on the D: volume:** about 1 s per commit under load in
  rollback-journal mode.
  - **Fix:** WAL with `synchronous=FULL` (ADR-046), so durability is unchanged.
- **Role revocation lagged until token expiry:** tokens carried roles.
  - **Fix:** effective roles are now token ∩ stored (ADR-043).
- **My own test bug:** an early persistence test asserted `verify_all()` was truthy. That
  passed only because the keys changed, so there *were* problems.
  - **Fix:** the test now pins keys and asserts `== []`.
- **Two earlier-phase tests encoded facts that Phase 8 changed:**
  - `report.docx` now has a handler, so the "no handler" example became
    `mapping.http_fetch`.
  - The new demo routes moved to a separate Phase 8 truth table.

  Neither change weakens a control.
