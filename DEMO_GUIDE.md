# Nethric AI: demo guide

This guide runs a complete, local demonstration of Nethric AI on a deliberately simple,
**simulated** web application. It covers every step of an approved assessment, from
creating the project to a validated Word report, and explains which results are real and
which are simulated.

Everything runs on your own machine on loopback (`127.0.0.1`). Nothing contacts the
internet, and nothing is tested except the bundled lab application.

## What you will see

1. **Project and scope:** an administrator creates a project and approves an
   *isolated lab* assessment with a pinned, digest-locked scope (`/waf-test` is excluded).
2. **Capabilities:** the administrator enables four catalogued capabilities, which all
   ship disabled: inventory import, analyst browser capture, evidence review and DOCX
   reporting.
3. **Recon:** an analyst imports an approved inventory list. Out-of-scope entries are
   recorded as denied, not visited.
4. **Browser workspace:** the analyst requests two browser sessions (a normal user and an
   administrator). A *different* person approves each request. The analyst signs in with
   vaulted credentials and an MFA code, then browses profile, API, password-reset and
   admin pages. An open-redirect to an external site is blocked by the network guard.
5. **Application map:** 13 features are mapped (login, MFA, password reset, profile,
   admin, API…) with 62 in-scope review objectives from the versioned test-case catalog.
6. **Knowledge-guided planning:** a checklist is uploaded, independently approved, and its
   relationships reviewed. The orchestrator plans against it, citing sources, and adapts
   to what it observes: it respects a rate limit and waits for re-authentication after a
   logout. A human approves two follow-ups and rejects one.
7. **Evidence review:** 11 specialist reviewers propose 12 candidates, and a deterministic
   verifier checks each one. An independent auditor (the admin) accepts three for review
   and asks for more evidence on a fourth. A different human reviewer (Rita) confirms two
   of the three with severity justifications and dismisses the third.
8. **Coverage:** the analyst records the two failed objectives (with evidence) and marks
   one objective not applicable (brute-force testing was not approved).
9. **Report:** a Word report is generated as an approved action, validated against the
   stored records, downloaded, reopened and validated again.

The dashboard then shows all of it: overview, recon, browser sessions, application map,
knowledge hub, prompts and skills, test cases, agent control center, findings, evidence,
audit timeline, reports and settings.

## Run it

Prerequisites: Python 3.12 with `uv`, and Node.js (verified with v24).

```bash
cd backend
uv sync --extra browser
uv run python -m playwright install --only-shell chromium     # once

# Reset everything and run the full workflow (about 5 minutes with real Chromium)
uv run python scripts/demo_lab.py run --fresh
```

The command prints a summary and ends with lines like:

```
report: ...\backend\demo_lab_data\out\nethric-demo-report.docx
  reopened + validated against stored records: OK
  API validation: True []
```

Open `backend/demo_lab_data/out/nethric-demo-report.docx` in Word or LibreOffice.

### Explore the dashboard

```bash
# terminal 1 (backend/): serve the demo state on http://127.0.0.1:8000
uv run python scripts/demo_lab.py serve

# terminal 2: the dashboard on http://127.0.0.1:5173
npm --prefix frontend install
npm --prefix frontend run dev
```

Sign in as any of the demo people. They all use the password `DemoPass123!`, which is a
throwaway credential that is recreated on every `--fresh` run.

| Person | Email | Roles | Use it to see |
|---|---|---|---|
| Admin | `admin@demo.test` | all (bootstrap admin) | Settings → capabilities, people and roles; audit decisions |
| Ana | `ana@demo.test` | analyst | Recon, browser workspace, map, agent runs, reports |
| Aaron | `aaron@demo.test` | analyst, action approver | approvals |
| Rita | `rita@demo.test` | analyst, reviewer | final review of findings |

You can also run the remaining step in the UI. The candidate *x-frame-options missing on
Dashboard* is waiting for more evidence, and other verified candidates are waiting for
audit.

### Reset

`scripts/demo_lab.py run --fresh` deletes `backend/demo_lab_data/` (database, LangGraph
checkpoints, demo keys and outputs) and starts again. The lab application's state (its
sessions and reset requests) is reset at the start of every run.

Options:
- `--fake-browser` uses the in-process test driver instead of Chromium (faster, no
  browser needed).
- `--dir PATH` keeps the demo state somewhere else.

## Actual versus simulated

| Part | Status in this demo | Notes |
|---|---|---|
| Target application | **Simulated** | A deterministic FastAPI fixture (`labs/demo_fixture.py`) with login, MFA, password reset, profile, admin and API pages, served on `127.0.0.1:8765`. Its weaknesses (HTTP login form, missing headers) are intentional. |
| Ground truth | **Simulated, fixed** | Expected features, auth requirements and per-role access are hand-written in `labs/demo_fixture_truth.py`. Tests check the mapper against them (100% on this fixture). The mapper was developed with this fixture, so this is a regression baseline, not proof that it generalises. |
| Inventory and orchestrator sources | **Simulated** | Fixed exports (`labs/demo_fixture_exports.py`) stand in for client inventory files. |
| Browser capture | **Actual** | Real headless Chromium 161 (Playwright), so every request really passes the scope guard. 23 evidence items in the clean run were captured this way. |
| Policy, approvals, execution gate, budgets | **Actual** | The same code paths as production. Approvals are signed, request-bound and separated by person. |
| Specialist agents and orchestrator | **Actual, rule-based** | Deterministic Python agents; **no LLM is called** and no external service is used. Model-backed agents can plug in later behind the same contracts. |
| Human decisions | **Scripted** | The demo script plays four people through the real API. The decisions are the script's, not the result of independent expert review. |
| Findings | **Actual workflow, simulated target** | The two confirmed findings (cleartext login form, missing CSP on the profile page) are real properties of the fixture, confirmed through the real verify → audit → review sequence. They say nothing about any real system. |
| Coverage | **Actual** | 2 of 62 in-scope objectives conclusive (3.2%) and one marked not applicable. Most objectives stay *not assessed*, and the report says so. |
| Word report | **Actual** | Generated with python-docx from stored records. It is checked against them before storage, rechecked after download, and labelled SIMULATED TARGET throughout. |

### Clean-start run recorded for this release

Run with `scripts/demo_lab.py run --fresh` and real Chromium, on 2026-12-23 on the
development workstation (Windows, SQLite):

- recon import completed (11 observations); 2 browser sessions; 1 external redirect
  blocked (`network_boundary`)
- 130 observations (126 in scope, 1 excluded, 3 boundary-denied), 25 evidence items,
  13 features
- orchestrator: status `partial` (one follow-up was deliberately rejected), 2 iterations,
  adaptations `respect_protective_control`, `prioritise_objectives`,
  `await_reauthentication`; 12 of the recommendations cite reviewed knowledge
- review wave: 11/11 specialist tasks completed, 12 candidates; 2 confirmed (low),
  1 dismissed, 1 needs more evidence, 8 verified and awaiting audit
- report: 2 reviewed findings, 10 unconfirmed items listed separately, coverage 2/62,
  reopened and validated: OK
- elapsed 312 s (a repeat run on the final release code took 277 s with identical counts)

Your numbers can differ slightly (timestamps, identifiers, digests). The counts above are
deterministic for the fixture.

## Reading the dashboard

Badges distinguish record kinds everywhere:

| Badge | Meaning |
|---|---|
| **Observation** | Raw, untrusted data recorded by an approved capability. Not a finding. |
| **Candidate** | Proposed by a specialist agent. Unconfirmed until independent audit and human review. |
| **Reviewed finding** | Confirmed by an independent human reviewer against its current content digest. |
| **Limitation** | What a record does not establish. Read it alongside the claim. |
| **Simulated** | Produced against the isolated lab fixture, not a real system. |

SHA-256 values shown in the dashboard and report verify **byte integrity only**. They do
not show that content is correct, complete or exploitable.

## Limits of this demo

- Browser sessions are held in server memory. After a restart, the Browser Workspace
  list is empty, but the captures remain as observations and evidence.
- Removing a role takes effect on the user's next request. Adding a role takes effect at
  their next sign-in.
- The demo uses SQLite. PostgreSQL is the target for deployments but was not exercised
  here.
- The report was opened and validated with python-docx. It has not been checked in every
  Word version.
