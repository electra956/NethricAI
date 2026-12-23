# Phase handoff

## Current phase: 4 (Application Mapping & Test Case Foundation): **checkpoint passed** (Docker/PostgreSQL host blocker carried over)
Date: 2026-12-22. **Stop at the Phase 4 checkpoint. Do not start Phase 5 without owner approval.**

Phase 4 follows the owner's Phase 4 prompt, which replaces the earlier roadmap's Phase 4
(agents/LangGraph). That work moves to Phase 5; see ADR-020 and `docs/roadmap.md`.

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **226 passed** (200 Phase 1–3 + 26 Phase 4) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 83 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `npm --prefix frontend run build` | `tsc -b && vite build`: 0 errors |
| Alembic `0003_phase4_mapping` upgrade/downgrade (SQLite) | ok |
| UI check | `backend/scripts/phase4_seed_demo.py` seeded a DB through the real API with real Chromium. Backend + Vite served it, and headless Chromium screenshots showed the feature tree, React Flow graph, feature detail and coverage matrix rendering correctly. |

**Mapping accuracy:**
- Lab fixture: features 18/18, auth requirements 7/7, login workflow correct.
- Held-out corpus (not used for tuning): **28/32 = 0.875**. Errors are listed in
  `docs/acceptance/phase-4.md`.
- Criteria D1–D14 are mapped to evidence in that same file.

### Delivered in Phase 4
- **Application graph** (`secassess/mapping/`, `contracts/mapping.py`):
  - **Nodes and edges:** 12 node kinds (feature, page, asset, endpoint, HTTP method, form,
    schema field, role, workflow, auth requirement, evidence, trust boundary) and 15 edge
    kinds. IDs are stable (hash of project, engagement, kind, key).
  - **Basis:** every item is marked `observed`, `inferred` or `analyst`. Inferences carry
    the rule id, a rationale and a confidence.
  - **Auth requirements:** marked observed only when demonstrated; otherwise inferred at
    low confidence.
  - **Trust zones:** public, authenticated, third_party, excluded.
  - **Captures:** tampered browser captures are excluded with a warning.
- **Analyst corrections:**
  - Six kinds: set type, rename, create feature, assign, set auth requirement, reject
    inference.
  - Append-only, audited (`mapping.corrected`), humans with the analyst role only.
  - They can never override observed facts.
- **Feature tree / detail:** categories → features. Each feature shows its endpoints and
  methods (with observed statuses), pages, schema-only forms, roles, auth requirements with
  their basis, workflows, evidence ids, and mapped test cases with coverage.
- **Test-case catalog** (`coverage/catalog/baseline.yaml` v1.0.0):
  - 31 review objectives across login/session, password reset, profile, API authorization,
    privacy, business workflow and configuration.
  - OWASP/CWE references are included only where clear, and some cases are deliberately
    unreferenced.
  - The schema forbids payload fields, and `baseline.lock.json` forces a version bump on
    any content change.
- **Mapping service:** feature type → applicable cases. A case is `conditional` when a
  prerequisite (password field, ≥2 roles, object identifiers, state-changing method) was
  not observed.
- **Coverage:**
  - Nine states with an explicit transition table, humans only.
  - `passed`/`failed` need a reason and engagement evidence that still verifies.
  - Per-action-approval cases need an independent `action_approver`; isolated-lab-only
    cases are refused outside a lab.
  - The effective state downgrades to `inconclusive` when evidence stops verifying or the
    case changes.
  - Coverage and pass rate are reported with numerators and denominators. History and
    audit (`coverage.updated`) are kept.
- **API** (`api/mapping_routes.py`): graph, feature tree, feature detail, corrections,
  test cases, coverage matrix, transitions and history. Cross-project requests return 404.
- **Frontend** (`frontend/src/components/mapping/`, `@xyflow/react` 12): a "Mapping &
  Coverage" view with the expandable tree, the React Flow graph, the feature panel
  (coverage controls, corrections) and the coverage matrix.
  - Graph: layered layout, basis-styled nodes and edges (dashed = inferred), focus on the
    selected feature.
- **Persistence:** `mapping_corrections`, `coverage_records`, `coverage_events` (migration 0003).

### Changes to earlier-phase code
- **ADR-024 bug fix (Phase 1 latent):**
  - The problem: `FrozenModel` digests depended on `PYTHONHASHSEED` whenever a model held a
    multi-element set. Pinned engagement digests therefore did not survive a restart (the
    policy failed closed, but wrongly).
  - The fix: set-valued fields now serialize sorted, and a cross-process regression test
    was added.
  - Consequence: engagements pinned by earlier builds in an existing database need
    re-approval.
- `recon/sanitize.py`: relative `Location` headers are kept (query values stripped), so
  redirects to login are recognised as observed auth requirements.
- `recon/modules.py`: form observations add `field_autocomplete` / `field_required`
  (additive).
- `evidence/integrity.py`: `read_verified()` returns bytes only if they still match their
  SHA-256.
- `.gitignore`: local demo artefacts (`*.keys`, demo/dev SQLite files).

### Shipped safety state (unchanged)
- `workers_enabled=False` by default, `active_validation_enabled=False`.
- All capabilities start disabled; an admin enables them.
- Mapping and coverage perform no network activity and trigger no actions.

### Open items / blockers
1. **Docker & PostgreSQL** not installed (carried over); Phase 4 tables are tested on SQLite only.
2. **Classifier generalisation:** 0.875 on the held-out corpus. The misses are OAuth/session
   routes and account deletion. The rules are deterministic and versioned; model-assisted
   inference (Phase 5) must keep the `inferred` basis and the analyst-correction path.
3. **Search, file upload, registration** have no or few baseline objectives, and a search
   feature currently maps to 0 cases. Extending the catalog needs a version bump.
4. **Coverage evidence picker** offers the feature's evidence ids only; analysts cannot yet
   attach free-text review notes as evidence (notes go in the reason).
5. The graph is rebuilt per request (fine at fixture scale; cache by observation and
   correction digest if engagements grow large).
6. Carried over: egress proxy, `mapping.http_fetch` handler, uv trampoline notice, missing
   original source documents (ADR-001), Starlette `httpx2` deprecation warning.

### Next phase (5), once approved
Agents and workflows (moved from the old Phase 4): a LangGraph planner proposing
`ActionRequest`s from observations and uncovered coverage pairs, a prompt review workflow,
model-assisted classification as `basis=inferred` with analyst correction, and redacted
opt-in tracing.
