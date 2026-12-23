# Phase 4 acceptance evidence

Status: **Passed** (2026-12-22) on this workstation. Live PostgreSQL/Docker verification
is still blocked (carried over: neither is installed).

**Deliverable:** an application feature graph, an understandable feature tree and a baseline
coverage matrix.

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **226 passed** (200 Phase 1–3 + 26 Phase 4) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 83 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `npm --prefix frontend run build` (`tsc -b && vite build`) | 0 errors, `dist/assets/index-*.js` (418.5 kB) |
| `alembic upgrade head` / `downgrade 0002_phase3_recon` (SQLite) | `0003_phase4_mapping` creates/drops `mapping_corrections`, `coverage_records`, `coverage_events` |
| `python backend/scripts/phase4_seed_demo.py` + uvicorn + Vite, checked with headless Chromium | Mapping UI rendered: feature tree, React Flow graph, feature detail, coverage matrix (screenshots reviewed during the phase; not committed) |

## Mapping accuracy (reproducible)

| Measure | Result | Source |
|---|---|---|
| Feature classification, lab fixture | **18/18 correct, recall 1.0** | `test_fixture_mapping_accuracy` vs `labs/demo_fixture_truth.py` |
| Auth requirement, lab fixture | **7/7 correct, recall 1.0** | same |
| Login workflow | `/login → /mfa → /dashboard` inferred | same |
| Feature classification, held-out corpus (not used for tuning) | **28/32 = 0.875** (floor 0.85) | `test_held_out_classification_accuracy`, `tests/phase4_heldout.py` |

Held-out errors, left uncorrected: `/users/sign_in` → user_profile (expected login),
`/session/new` → other (login), `/oauth/authorize` → other (login), `/account/delete` →
user_profile (privacy). The classifier was developed alongside the fixture, so the fixture
score is a regression baseline, not evidence of generalisation.

## Criteria → evidence

| # | Criterion | Evidence |
|---|---|---|
| D1 | Stable nodes: feature, page, asset, endpoint, HTTP method, form, schema field, role, workflow, auth requirement, evidence (+ trust boundary) | `contracts/mapping.py`; `test_graph_has_every_node_kind`; `test_build_is_deterministic_and_ids_are_stable` (identical non-evidence ids across independent runs) |
| D2 | Links: navigation, business features, endpoints, trust boundaries | 15 edge kinds asserted in `test_graph_has_every_node_kind`; `test_roles_trust_boundaries_and_scope` |
| D3 | Observed facts separated from inferences | `basis` on every node/edge; `test_observed_facts_are_separated_from_inferences` |
| D4 | Authorized analysts correct classifications | `test_analyst_corrections_override_inferences_only` (type, rename, create, assign, auth requirement, reject inference; observed facts protected; agents refused; audited); API `POST …/mapping/corrections` |
| D5 | React Flow graph + expandable feature tree; selection shows endpoints, roles, evidence, auth requirements, coverage | `frontend/src/components/mapping/*`; `test_feature_tree_exposes_endpoints_roles_auth_evidence`; `test_mapping_and_coverage_api`; rendered UI check |
| D6 | Versioned catalog with feature type, objective, OWASP/CWE when supported, prerequisites, expected behaviour, evidence requirements, review method, applicability, approval requirement | `coverage/catalog/baseline.yaml`; `test_catalog_is_valid_versioned_and_locked`, `test_content_change_without_version_bump_is_detected` |
| D7 | Baseline objectives: login, password reset, profiles, API authorization, privacy, business workflows | TC-AUTH-001…009, TC-PWR-001…004, TC-PRF-001…004, TC-API-001…006, TC-PRV-001…004, TC-BIZ-001…003, TC-CFG-001 |
| D8 | Review objectives, not exploit payloads | `extra="forbid"` schema; `test_catalog_schema_rejects_payload_fields` |
| D9 | Feature-to-test mapping service | `coverage/mapping.py`; `test_mapping_applicability_and_conditions` |
| D10 | Coverage states (9) | `CoverageState`; transition table in `coverage/service.py`; `test_unknown_is_never_passed_and_transitions_are_enforced`, `test_per_action_approval_requires_independent_approver`, `test_not_applicable_needs_reason_and_is_excluded_from_math`, `test_isolated_lab_only_cases_cannot_start_in_production`, `test_unmapped_pairs_are_refused` |
| D11 | Unknown tests never marked passed | default `not_assessed`; no skip to `passed`; evidence required; `test_everything_starts_not_assessed`; `test_stale_results_are_downgraded_to_inconclusive` |
| D12 | Coverage math validated | `test_coverage_math`, `test_matrix_totals_are_consistent` |
| D13 | Mapping accuracy against a known fixture | table above |
| D14 | Isolation and integrity | non-member 404s in `test_mapping_and_coverage_api`; `test_tampered_capture_is_not_used`; `test_graph_contains_no_secrets` |
