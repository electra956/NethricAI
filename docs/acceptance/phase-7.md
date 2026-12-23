# Phase 7 acceptance evidence

Status: **Passed** (2026-12-23) on this workstation (SQLite; PostgreSQL/Docker still not
installed).

**Acceptance statement:** *Specialist reviews produce traceable candidate findings;
invalid evidence is rejected; independent audit and reviewer decisions control
confirmation; no unapproved action occurs.*

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **282 passed** (266 Phase 1–6 + 16 Phase 7) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 113 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| Alembic `0006_phase7_findings` (SQLite) | upgrade and downgrade OK |

## What a wave produced on the lab fixture (real run)

- **Wave structure:** wave 1 ran 9 independent domains; wave 2 ran privacy and business
  logic after their dependencies.
- **Verified candidates (10):** credentials over cleartext HTTP (authentication); `sid`
  cookie without HttpOnly/SameSite (session); credentialed CORS wildcard (API); CSP and
  X-Frame-Options missing on 3 pages (configuration); third-party telemetry reference
  (privacy).
- **Missing evidence instead of guesses:** server-side input (isolated-lab validation
  needed), business logic, file handling, AI application, throttling, cross-role
  authorization.
- **Two flaws in my own specialists, caught during development:**
  - The API reviewer proposed MEDIUM. The verifier rejected it, because the evidence only
    supports LOW, so the reviewer was recalibrated.
  - The client-input reviewer raised a false CSRF candidate. It compared SameSite with the
    wrong letter case, and was fixed.

## Criteria → evidence

| # | Criterion | Evidence |
|---|---|---|
| G1 | Typed specialist agents for all 11 domains, receiving approved evidence, features, skills/knowledge, expected behaviour | `review/specialists.py`, `PacketBuilder`; `test_default_agents_cover_all_domains`, `test_specialist_reviews_produce_traceable_candidates` |
| G2 | Candidates with uncertainty and missing evidence; validation kept in labs | same test (server-input: no candidate; "isolated-lab" missing evidence); `needs_lab_validation` is a flag only |
| G3 | Bounded parallel waves: dependencies, shared budgets, timeouts, cancellation, validated results | `test_bounded_parallelism_timeouts_dependencies_and_budget`, `test_cancellation_discards_running_results` |
| G4 | No exploit chains; evidence-based impact without invented compromise/reachability | tool-less agents (`test_specialist_agents_are_tool_less`); `test_impact_analysis_uses_observed_facts_only`; `test_unsupported_conclusions_are_rejected` |
| G5 | Separate collection, verification, audit roles; provenance, scope binding, byte integrity, sufficiency, objective verified | `review/findings.py`; `test_missing_and_mismatched_evidence_is_rejected` |
| G6 | Originating agent cannot rewrite audit decisions or confirm its findings; reviewer approval and severity justification | `test_independent_audit_and_reviewer_control_confirmation`; tampered audit decision ignored in `test_tampering_blocks_confirmation` |
| G7 | False positives | `test_false_positive_is_rejected` |
| G8 | Duplicate findings | `test_duplicate_findings_are_merged`; a confirmed finding is not reopened (G6 test) |
| G9 | Missing evidence | `test_missing_and_mismatched_evidence_is_rejected` |
| G10 | Tampering | `test_tampering_blocks_confirmation` (evidence bytes, candidate row, audit decision) |
| G11 | Audit outage | `test_audit_outage_fails_closed` |
| G12 | Unauthorized tool use | `test_unauthorized_tool_use_is_rejected` (tool_calls/actions/execute → invalid; no extra policy decisions or executions) |
| G13 | Unsupported conclusions | `test_unsupported_conclusions_are_rejected` |
| G14 | No unapproved action | the wave runs only as an approved `evidence.review` decision (`test_wave_is_itself_an_approved_action`); only `inventory.import`/`evidence.review` decisions appear in the audit log |
| G15 | API with project isolation | `test_review_api_flow` |
