# Phase 10.5 acceptance: Live Agentic Workflow Visualization

Date: 2026-12-24. Base: 0.10.0rc1 (commit `95af9ce`) plus the uncommitted Phase 10.5 working
tree. All results below are real output from this machine.

## Criteria

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | The workflow diagram is fully interactive | **Pass** | React Flow with zoom, pan, minimap, node selection, expandable nodes, registry centring, filters, three modes, fit, full screen and export (`frontend/src/components/workflow/`) |
| 2 | Every implemented agent has a visible node | **Pass** | 30 nodes rendered: 12 pipeline, 7 supporting, 11 specialists. The catalog test checks every specialist domain and every orchestrator graph node. No XSS, SQLi or SSRF agents were invented (`test_catalog_covers_every_implemented_agent_and_graph_node`). |
| 3 | Actual backend events change node status | **Pass** | Backend: `test_real_run_drives_node_status_and_recovery_state`, `test_denied_import_shows_red_recon_and_blocked_run`. Browser: a new orchestrator run started while the page was open moved the stream from seq 935 to 1038, equal to the API's `last_seq`, and the orchestrator showed **Awaiting approval**. |
| 4 | Active workflow connections animate correctly | **Pass** | Edge rules are pure and unit-tested (`model.test.ts`): active only into planning or executing targets from a participating source, a one-shot transition into terminal-only nodes, traversed after completion, idle paths never animated, feedback edges only on backend-reported feedback |
| 5 | Parallel review agents are represented correctly | **Pass** | `test_review_wave_events_show_parallel_specialists`: at least 2 `review.started` events precede the first `review.task`. The replay screenshot shows specialists executing concurrently (`docs/demo/workflow/02_replay_parallel_specialists.png`). |
| 6 | The live feed reflects actual agent activity | **Pass** | Feed rows are the stored events with source, seq, measured durations and errors. It auto-scrolls when at the bottom (browser check `feed_scrolled_to_bottom: true`). |
| 7 | Completed and failed tasks remain visible | **Pass** | Node error counters persist after a later success (unit and backend tests). The Errors tab and the per-node recent events keep them. |
| 8 | Execution history survives page refresh | **Pass** | Browser: node states identical before and after reload. Reducer test: identical state from a shuffled history. |
| 9 | Sensitive information is protected | **Pass** | Redaction and bounds test (`test_telemetry_is_redacted_bounded_and_never_breaks_execution`). No `abc123` or `Set-Cookie` from captured traffic in events. Browser check: the demo password and `Set-Cookie` are absent from all 1,038 events. Tokens travel in the header, never in the URL. |
| 10 | Scope and approval controls remain enforced | **Pass** | Pause is checked after cancellation, kill switch, scope and budget; it is human-only and an agent principal is refused (`test_pause_stops_at_node_boundary_and_resume_continues`). Approve and Reject use the existing endpoints. Project isolation returns 404 on all workflow routes (`test_workflow_routes_are_project_isolated`). Telemetry authorizes nothing. |
| 11 | Existing application functionality is preserved | **Pass** | All 319 earlier backend tests still pass. 17/17 mandatory evaluation gates pass. CLI docs test passes. |

## Commands and results

| Command | Result |
|---|---|
| `uv run --no-sync ruff check src tests scripts evals` (backend) | All checks passed |
| `uv run --no-sync mypy` (backend, strict) | No issues in 129 source files |
| `uv run --no-sync pytest -q -p no:warnings -o addopts=""` (backend) | **328 passed** (319 earlier + 9 Phase 10.5) |
| `uv run --no-sync python -m evals.run` | Mandatory gates passed (`evals/results/eval-20261224T070249Z.json`) |
| `npx vitest run` (frontend, WSL) | **18 passed** (3 files) |
| `npx tsc -b` and `npm run build` (frontend) | Clean; built (the existing >500 kB chunk warning remains) |
| `cli/.venv` `pytest tests/test_docs_match_cli.py` | 13 passed |
| MkDocs strict build (`site/mkdocs.yml`) | Built; only INFO that `api.md` is not in the nav (unchanged) |
| Alembic `upgrade head` / `downgrade 0008` on a scratch SQLite DB | OK; migrated columns equal the ORM |
| Real deployment (WSL2, Docker, PostgreSQL 16): images rebuilt, `nethric-ai backup` at 0008, then `nethric-ai start` | `0008 → 0009` applied by the migrate service; all services healthy; login through the HTTPS edge works; the served dashboard bundle includes Live Workflow. Workflow routes not called there (no assessment exists yet) |
| Headless Chromium against the demo lab backend (scratch directory) | 30 nodes; live run streamed (seq 935 → 1038 = API); newest run auto-selected; Approve and Reject shown for the pending follow-ups; refresh identical; replay end = live; 0 console errors; no horizontal overflow at 420 px |

## Not verified or limitations

- The Docker lifecycle e2e (41 checks) was **not re-run**. Migration `0009` was applied to a
  real PostgreSQL deployment, but the live stream was not exercised through the nginx edge
  because that deployment has no assessment yet.
- Only headless Chromium was tested; Firefox, Safari and real mobile devices are untested.
- The stream is not load-tested; there is no performance claim.
- At phone width the pre-existing 240 px dashboard sidebar makes the workflow area narrow.
- In practice Pause is rarely clickable: lab runs finish in about a second. It is verified
  mid-run by the backend test.
- Agents remain rule-based. The visualizer shows "Not connected: rule-based" for every agent
  and marks the model gateway as Experimental.
