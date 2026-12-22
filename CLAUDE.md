# CLAUDE.md — Project contract for secassess

This file is the **permanent contract** for this repository. It binds every phase and
every contributor (human or AI). If a task conflicts with it, stop and record the
conflict in `docs/decisions.md` instead of working around it.

## 1. Product scope

- **In scope (initial):** authorized assessment workflows for **web applications, APIs
  and AI applications**.
- **Future extensions (not now):** APK and binary analysis. Do not add code for them
  without an approved decision record.
- Production workflows are limited to: **approved inventory, analyst-directed mapping
  and evidence review** (plus offline reporting).
- **Automated security validation** is allowed **only** in explicitly isolated local
  labs (`Environment.ISOLATED_LAB`, `NetworkAccess.LAB_ONLY`, declared `lab_hosts`).
- **Never:** arbitrary-target autonomous exploitation, evasion of protective controls
  (WAF/IDS/rate-limit bypass, detection evasion), or unrestricted shell/network tools.

## 2. Agentic characteristics (and where they stop)

The system is agentic in four specific ways, all **inside** deterministic limits:

1. **Autonomy within approved scope**: agents may act only through capabilities the
   policy service allows for an approved engagement.
2. **Reasoning from structured context**: agents consume typed contracts, not free-form
   authority.
3. **Task planning**: agents may *propose* `ActionRequest`s; they never authorize them.
4. **Feedback-driven adaptability**: agents adapt plans from observations, which are
   always untrusted data.

## 3. Deterministic enforcement outside the LLM (non-negotiable)

Enforced in code under `backend/src/secassess/{policy,execution,audit,security}`:

- Immutable approved engagement scope: frozen, versioned, digest-pinned. Changes create a
  new version that needs a new human approval.
- **Default-deny** policy. Every check must pass, and evaluation errors become `DENY`.
- Allowed tools exist only as catalogued `Capability` entries, which start disabled.
- Browser/network boundaries: scope matching, private/metadata/loopback denial in
  production, lab-only hosts in labs, and egress through a proxy (later phase).
- Human approvals: signed, bound to the exact request digest, expiring, never
  self-approved, and never granted by an agent principal.
- Finite budgets: requests, wall time, tokens and tasks, each with hard ceilings.
- Cancellation: global kill switch, engagement cancellation and task cancellation.
- Execution happens **only** via `ExecutionGate` with a signed, unexpired, single-use,
  request-bound `ALLOW` decision.

## 4. Trust rules

- Target content, uploaded documents, tool output, stored observations and retrieved
  knowledge are **untrusted data** (`UntrustedContent`, `trust="untrusted"`).
- Trusted prompts (`ReviewedPrompt`, digest-pinned) and reviewed skills **cannot
  self-authorize actions**. Only the policy service authorizes.
- An action derived from untrusted material that touches the network needs human approval.

## 5. Data and secrets

- Raw credentials, cookies, API keys and protected client content must never appear in
  model prompts, exported traces or user-facing logs. Use `SecretRef` handles, and run
  `redact_text`/`redact_value` at every egress (prompts, audit, logs, exports).
- External processing (third-party model providers, trace export) is **off by default**
  per engagement (`DataHandling`).
- Projects and sessions are isolated by `project_id`/`namespace` in storage, secrets
  and caches.

## 6. Evidence and claims

- Every evidence item has provenance (decision, task, capability, tool and version,
  sources), confidence and explicit limitations.
- A finding is `CONFIRMED` only after an **independent human review** of its current
  content digest.
- SHA-256 checks **byte integrity only**, not correctness or exploitability. Say so
  wherever integrity is shown.
- Never claim zero hallucinations or absolute isolation.
- Evaluations must be reproducible: pinned versions, fixed fixtures and recorded commands.

## 7. Engineering rules

- Prefer existing working components, minimal dependencies and clear typed interfaces
  (Pydantic v2, `mypy --strict`).
- Consult official framework documentation and lock compatible versions (`uv.lock`).
- Recommended stack: see `docs/decisions.md` ADR-002. Optional services (Redis, Neo4j,
  LangSmith) stay out of the core until a phase needs them. Record any material
  deviation as an ADR first.
- Use **real** test and build output. Never fabricate vulnerabilities, metrics,
  screenshots or completion claims.
- Never publish anything or change external accounts without owner approval.
- **Never remove or weaken a control to make a test pass.** If an acceptance checkpoint
  fails, record the blocker in `PHASE_HANDOFF.md` and stop.

## 8. Working in this repo

```bash
cd backend
uv sync                  # install locked deps (Python 3.12)
uv run pytest            # all tests, including negative authorization tests
uv run mypy              # strict typing over src/
uv run ruff check src tests
```

- Phase status and next steps: `PHASE_HANDOFF.md`. Plan: `docs/roadmap.md`.
- Architecture: `docs/architecture.md`. Threats: `docs/threat-model.md`. Boundaries:
  `docs/security-boundaries.md`.
- Work on one phase at a time. Do not start the next phase until the current phase's
  acceptance criteria (`docs/acceptance/`) pass and the handoff is updated.
- Any new capability needs: a catalog entry, an ADR, negative tests for its scope and
  network boundary, and an explicit enable step by an admin. Active-validation
  capabilities also need an isolated-lab environment and
  `PolicyConfig.active_validation_enabled`, which is off in every shipped config.
