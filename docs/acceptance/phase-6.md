# Phase 6 acceptance evidence

Status: **Passed** (2026-12-23) on this workstation. Live PostgreSQL, Docker and LangSmith
were not available. Tracing was verified against a fake LangSmith client, and checkpoints
use the SQLite saver.

**Acceptance statement:** *A local fixture demonstrates evidence-driven plan changes,
bounded independent work and successful cancellation/resumption. Policy decisions remain
outside the model.*

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **266 passed** (249 Phase 1–5 + 17 Phase 6) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 106 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| Alembic `0005_phase6_orchestrator` (SQLite) | upgrade and downgrade OK |
| `python backend/scripts/phase6_demo.py` | see the demo transcript below |

## Demo transcript (abridged, real output)

```
run …: awaiting_approval after 14 steps, iteration 1
PLANNING     tasks: t001:inventory<-[], t002:normalize<-[t001], t003:map_features<-[t002], …
             awaiting human approval for: [/, /dashboard, /login]
resumed after restart -> partial (0 task(s) not done; gaps: follow_up_rejected), 2 iterations, 34 steps
AUTONOMY     tasks done without step-by-step input: 11
REASONING    TC-AUTH-002 - Login (login) has 1 observed endpoint(s); sources: Authentication
             hardening checklist [lines 3-6, Brute force protection]
ADAPTABILITY [prioritise_objectives] authentication/session objectives ranked first
             [incorporate_new_evidence] replan to re-map and re-recommend (evidence: 8 items)
             [respect_protective_control] follow-ups to 127.0.0.1 suppressed (evidence: 1 item)
PLANNING     plan history: (1, initial plan, 6), (2, replan: re-rank …, 5)
POLICY       follow-ups: (/, approved_for_analyst), (/dashboard, approved_for_analyst), (/login, rejected)
```

## Criteria → evidence

| # | Criterion | Evidence |
|---|---|---|
| F1 | Stateful LangGraph orchestrator: typed state, task ids, dependencies, durable checkpoints, immutable authz reference, budgets, approvals, completion criteria | `orchestrator/engine.py`; `test_workflow_completes_with_typed_tasks_and_prompt_manifests`, `test_authorization_reference_is_immutable` |
| F2 | PromptBuilder: approved global and role prompts, reviewed SKILL.md, bounded RAG, state; untrusted kept separate; versions recorded | `orchestrator/prompt_builder.py`; `test_prompt_builder_separates_untrusted_and_uses_reviewed_skills_only`; `prompt.built` audit |
| F3 | Workflow validate → plan → inventory → normalize → map → retrieve → recommend → policy/approval → evaluate → gaps → replan/complete | task order assertion in F1 test; graph diagram in `docs/architecture.md` §9 |
| F4 | Dynamic task selection, finite retries, interruption, resumption, cancellation, explicit states | `test_interrupt_and_resume_across_restart`, `test_crash_mid_run_resumes_from_checkpoint`, `test_cancellation_while_awaiting_and_kill_switch`, `test_budget_exhaustion` (denials not retried) |
| F5 | Replanning never expands scope or tools; no shell, unrestricted network or exploitation | `test_replanning_and_model_cannot_expand_scope_or_tools`; `test_orchestrator_cannot_grant_itself_authority` (static) |
| F6 | Internal audit events; optional redacted opt-in LangSmith tracing | `orchestrator.run/task/plan`, `prompt.built`; `test_tracing_is_opt_in_and_redacted` (ambient `LANGSMITH_TRACING=true` ignored) |
| F7 | Four agentic characteristics on lab fixtures | `test_evidence_driven_replanning_and_four_agentic_characteristics`; `scripts/phase6_demo.py` |
| F8 | Missing knowledge | `test_missing_knowledge` |
| F9 | Duplicate task | `test_duplicate_tasks_runs_and_sources` |
| F10 | Stale approval | `test_stale_approval_never_allows` |
| F11 | Budget exhaustion | `test_budget_exhaustion` (engagement budget and run step budget) |
| F12 | Expired session | `test_expired_window_and_expired_application_session` |
| F13 | Rejected action | `test_rejected_action_and_reject_permissions` |
| F14 | Policy decisions remain outside the model | ALLOWs come from `policy.decision` audit events (F7 test); model output only via `PlanValidator`; `test_orchestrator_api_flow` (requester cannot approve; disabled capability ⇒ blocked) |
