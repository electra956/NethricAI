# Phase 10.6 acceptance: Agentic Security Command Center and UI/UX Transformation

Date: 2026-12-25. Base: commit `37214a8` plus the uncommitted login changes and the Phase
10.6 working tree. Frontend-only phase: no backend code changed. All results below are real
output from this machine.

Browser evidence comes from headless Chromium against the Phase 10.5 demo-lab backend (real
pipeline, simulated target) at 1440×960 and 1280×900. The check script lives outside the
repository.

## Criteria

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | Coherent assessment journey | **Pass** | Command Center journey strip (9 steps) from target to report, derived from recorded data (`journey.ts`, 4 unit tests). Every step links to its workspace. The wizard is one click away. Screenshot `01_command_center_live.png`. |
| 2 | Real agent states in a graphical workflow | **Pass** | Compact React Flow diagram, 23 nodes, using the Phase 10.5 reducer and edge rules. During a live run started from outside the page, nodes changed state and edges animated only from recorded events (`03_command_center_after_live_run.png`). |
| 3 | Actual execution events in real time | **Pass** | Feed `data-last-seq` moved 1862 → 1965, equal to the API's `last_seq` (1965). Run Control showed the run's real final status, **awaiting approval**, in all six samples over 6 s. |
| 4 | Feature map integrated | **Pass** | Application Map workspace. Inferred features labelled "inferred · hypothesis" (14 labels in the demo map, `07_application_map.png`). The agent drawer lists features linked to the agent's candidates. |
| 5 | Accurate capability status | **Pass** | Registry shows 30 components with maturity, capability state, "Rules · no model" and 5 "Evidence gaps only" badges. XSS and SQLi are shown as categories, not agents (unit test `maps every brief agent to registered nodes and invents none`). Recon shows active scanning as **Not implemented**. Gaps listed in `docs/COMMAND_CENTER.md` §6. |
| 6 | Existing features preserved | **Pass** | Every earlier screen is reachable as a tab. Live Workflow unchanged except colours and an agent filter. Import form retained under Recon › Import Assets (browser check `import_tab: 1`). |
| 7 | Frontend and backend regression tests pass | **Pass** | Backend: `pytest` **328 passed**, ruff clean, mypy clean (129 files). Frontend: `tsc` clean, Vitest **33 passed** (18 earlier + 15 new), production build OK. |
| 8 | Clearly labelled management demo | **Pass** | "SIMULATED DEMO" banner with recording time and backend commit. Replays 861 recorded events (`861/861` at the end). **0 non-GET requests** during the demo. Fixture validated by a type guard (unit test). Screenshots `04`, `05`. |
| 9 | Components and API dependencies documented | **Pass** | `docs/COMMAND_CENTER.md` §7 (file → purpose → routes), ADR-064, CHANGELOG. |
| 10 | Missing backend functionality reported honestly | **Pass** | `docs/COMMAND_CENTER.md` §6 and in-UI labels ("Not bound", "Not recorded", "Rules · no model"). The Models tab states that providers are used for connection tests only. |

## Additional checks

| Check | Result |
|---|---|
| Console errors (whole browser run, analyst and admin) | 0 |
| Secrets in the DOM (demo password, session token, `Bearer `) | none |
| Horizontal overflow at 1440 px and 1280 px | none |
| Agent drawer fields (task, model, features, start, duration, evidence, policy, errors, results) | all 9 present |
| Wizard: `Crypto.com` as an approved asset | "is not an http/https URL (did you mean https://Crypto.com?)"; Next disabled |
| Demo fixture secret scan (passwords, tokens, cookies, keys) | none |

## Defects found and fixed during acceptance

1. **Stale run status.** Overlapping refreshes resolved out of order, so Run Control kept
   showing "running". Fixed with a single-flight refresh plus a trailing refresh.
2. **Starved updates.** The first fix (newest-request-wins) discarded every response during
   an event burst. Replaced by the single-flight design.
3. **Unreadable compact diagram** (7 columns at fit). Replaced by a 5-column snake layout.
4. **Registry columns overlapping.** Fixed widths, wrapping mono cells, Enabled column merged.
5. **Recorded architecture showed specialists as disabled**, because capabilities are
   in-memory and the demo server had restarted. Re-recorded with the capabilities that the
   recorded run used.

## Not verified

- The WSL production deployment (https://localhost:8443) was not rebuilt with this UI, and it
  has no engagement.
- Screen-reader walkthrough; keyboard navigation was checked only for the drawer (Escape).
