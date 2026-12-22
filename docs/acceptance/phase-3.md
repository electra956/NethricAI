# Phase 3 acceptance evidence

Status: **Passed** (2026-12-22) on this workstation (Windows 11, Python 3.12.10,
Playwright 1.66.1, Chromium headless shell 161.0.8219.4). Live PostgreSQL/Docker
verification remains blocked (carried over from Phase 2: neither is installed here).

**Acceptance statement:** *An approved fixture can be mapped through manual browser
navigation and imported inventory. Unauthorized access, expired sessions and evidence
tampering fail safely.*

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **200 passed** in 117.66s |
| …same, Phase 3 files only (`tests/test_phase3_*.py`) | **45 passed** in 114.20s |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 69 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `alembic upgrade head` then `downgrade 0001_initial_phase2` (SQLite) | creates and drops `recon_observations`, `evidence_items`, `evidence_blobs` |
| `python scripts/phase3_demo.py` (real Chromium) | import completed; login + MFA; open redirect blocked (`network_boundary`); 429 backoff; 69 observations; integrity re-check ok |

`tests/test_phase3_playwright.py` skips (not fails) when the optional `browser` extra or
Chromium is missing. Here it **ran** against real Chromium (3 tests).

## Criteria → evidence

| # | Criterion | Evidence |
|---|---|---|
| C1 | Recon Agent with selectable modules: domain/subdomain, service/port, HTTP metadata, technology + security headers, content/endpoints, JS/API references, WAF/rate-limit indicators | `secassess/recon/modules.py`; `test_modules_extract_expected_observations_and_strip_secrets`, `test_module_selection_is_respected` |
| C2 | Approved passive sources, scoped analyst observations, inventory exports, isolated lab fixtures | `APPROVED_PASSIVE_SOURCES`, `IMPORTABLE_ORIGINS`; `test_other_formats`, `test_har_import_ignores_request_secrets`, `test_lab_fixture_origin_allowed_only_in_lab`, `test_rejections_fail_safe_and_are_audited` (unapproved source, lab fixture in production, agent requester) |
| C3 | No automatic active arbitrary-target scanners | Modules are pure functions; boundary test forbids socket/HTTP/browser imports outside `secassess/workers/` (`test_no_shell_or_raw_network_tooling_outside_models`, `test_workers_only_imported_lazily_by_composition_root`) |
| C4 | Discovered assets are observations, not authorized targets | `authorized_target: Literal[False]`; `test_import_classifies_scope_and_never_authorizes`; `test_agent_proposals_are_in_scope_only_and_need_approval` (agent proposals → `approval_required`) |
| C5 | Scope re-checked at redirects and network boundaries | `test_redirects_rechecked_every_hop`, `test_direct_navigation_to_excluded_or_foreign_hosts_refused`, `test_production_resolved_ip_boundary_defends_rebinding`; real Chromium: `test_fixture_mapped_via_manual_navigation_and_imported_inventory` steps 4 |
| C6 | Protective controls respected; blocked activity recorded | `test_protective_controls_are_respected` (429 → backoff, audited), `test_waf_block_triggers_backoff`; every blocked request is a `browser.request`/`blocked` audit event |
| C7 | Isolated Playwright workspace: analyst-led login, MFA, approved navigation | `secassess/browser/`, `secassess/workers/playwright_driver.py`; `test_manual_login_mfa_and_mapping_capture_is_minimal`, Playwright acceptance test; `scripts/phase3_demo.py --manual` (headed) |
| C8 | Minimal sanitized capture; no password values; no session tokens to the LLM | `FormField` has no value; `test_manual_login_mfa_and_mapping_capture_is_minimal` (no password, MFA code, CSRF value, email or token in observations, audit or evidence blobs), `test_observations_enter_prompts_only_as_fenced_untrusted_data`, `test_browser_workspace_api_flow` (API audit/events/observations clean) |
| C9 | Projects and test roles separated | `test_projects_owners_and_roles_are_isolated`, `test_roles_get_isolated_contexts` (real Chromium), API 404 for non-members |
| C10 | Expired sessions handled | `test_session_ttl_and_idle_expiry_fail_safe`, `test_session_lifetime_bounded_by_approval_expiry`, `test_application_session_expiry_detected_and_contained` |
| C11 | Contexts revoked on logout | `test_logout_revokes_context` (app logout observed + explicit logout) |
| C12 | Typed observations: stable ids, provenance, scope status, confidence, evidence refs, limitations; persisted | `ReconObservation`; `test_stable_ids_and_merge_on_reimport`; Alembic `0002_phase3_recon`; `test_tampering_detected_and_persistence_across_restart` (survives restart and verifies) |
| C13 | Evidence hashes and audit events for permitted/denied activity | `ObservationRecorder` + `EvidenceRecorder`; `browser.request`, `recon.import`, `observation.recorded`, `browser.session`, `protective_control.observed`, `capability.enabled` audit actions |
| C14 | Deterministic local demo fixture | `secassess/labs/demo_fixture.py`, `scripts/phase3_demo.py` |
| C15 | Cancellation | `test_cancellation_before_and_during_import` (nothing persisted), `test_kill_switch_stops_imports`, `test_cancellation_and_kill_switch_close_sessions`, `test_task_cancellation_blocks_in_flight_requests`, `test_engagement_suspension_closes_sessions` |
| C16 | Tampering fails safely | `test_observation_and_evidence_tampering_detected` (record edit, record+digest rewrite caught by audit anchor, blob edit), `test_staged_input_tampering_is_detected`, `test_forged_or_replayed_session_open_is_refused`, DB-level tampering in `test_tampering_detected_and_persistence_across_restart` |
| C17 | Unauthorized access fails safely | `test_policy_denials_unauthorized_and_disabled`, `test_session_needs_independent_human_approval`, `test_shipped_config_denies_sessions`, `test_shipped_defaults_deny`, `test_enablement_import_observations_and_isolation` |
| C18 | Budgets enforced end to end | `test_budget_is_enforced_per_request` |

## Integrity scope

SHA-256 and the audit anchors verify **byte integrity only**. They do not establish
that an observation is correct, complete or exploitable.
