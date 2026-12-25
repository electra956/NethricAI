# Phase 11.1 acceptance: Functional LLM Intelligence Layer

Date: 2026-12-25. Base: commit `003b6d8` plus the uncommitted Phase 11.1 working tree. All
results below are real output from this workstation. The real-model runs used local Ollama on
Windows (no data left the machine).

## Brief items

| # | Item | Result | Evidence |
|---|---|---|---|
| 1 | Repository audit | **Done** | `docs/LLM_INTELLIGENCE.md` §1 |
| 2 | Model configuration (provider, model, key, endpoint, max tokens, timeout, budgets; secure secrets) | **Pass** | `max_output_tokens`, `timeout_seconds`, `token_budget` on create/update (API test asserts round-trip); keys stay in the encrypted vault; no currency cost estimate (documented) |
| 3 | Standard model interface (structured generation, evidence analysis, grounded recommendations, errors, token usage, validation) | **Pass** | `StructuredModelClient.generate` with `ModelReviewOutput`; statuses `ok`, `invalid_output`, `error`, `blocked`, `budget_exhausted`, `unavailable`, `cancelled`; token counts recorded per call |
| 4 | Per-agent model assignment and state distinction | **Pass** | Rules, project default or explicit config; states `rule_based`, `connected`, `configured_untested`, `unavailable` (`test_agents_default_to_rules_and_report_model_states`); shown in Agents › Registry (`docs/demo/llm/01_registry_model_assignment.png`) |
| 5 | Structured, validated output; model cannot authorize, self-confirm or change scope | **Pass** | Invalid JSON and schema-rejected output recorded and rules kept (parametrized test); `action`/`confirm`/`scope`/`tool_call` fields rejected; no model candidate is ever `confirmed`; contradicting claim **rejected** by the verifier |
| 6 | Approved prompts, versioned SKILL.md, cited RAG as context; untrusted data cannot change instructions | **Pass** | System part: `global_system` + `evidence_reviewer_system` + reviewed `evidence-review` skill; packet fenced with a nonce; test asserts the fence never appears in the system part |
| 7 | Sanitized observability; optional LangSmith; no credentials or reasoning | **Pass** | `llm_calls`, `llm.call` events, `model.invoked` audit; test with a provider that echoes the key: the key appears in none of them; Ollama `think: false` and reasoning never read; LangSmith export is opt-in and metadata-only (not exercised against a live LangSmith) |
| 8 | Functional demonstration (rules vs model-assisted vs verification) | **Pass** | `scripts/llm_demo.py`; recorded results in `docs/demo/llm/`: mock (1 verified, 1 rejected) and `ollama / qwen3.5:2b` (valid structured output in 93 s; both claims rejected by the verifier) |
| 9 | Tests: mock, structured, invalid, timeout, availability, redaction, isolation, budget, policy; optional live smoke | **Pass** | `tests/test_phase11_1_llm.py`: 15 passed; live smoke test passed against `ollama / qwen3.5:2b` |
| 10 | Delivery docs | **Done** | `docs/LLM_INTELLIGENCE.md`, `docs/api.md` (117 routes), ADR-065, CHANGELOG, this file |

## Regression

| Check | Result |
|---|---|
| Backend `pytest` | **343 passed**, 1 skipped (live test, run separately: passed) |
| Backend ruff / mypy (135 files) | clean / clean |
| Alembic `0009 → 0010 → 0009 → 0010` on SQLite | OK; columns match the ORM |
| Frontend `tsc` / Vitest | clean / 33 passed |
| Headless Chromium against the demo-lab backend (Phase 11.1 check) | admin assignment in the registry, model call `ok/valid`, "Model call" feed rows, Admin limits shown, 0 console errors, no tokens in the page |
| Phase 10.6 browser check, re-run | passes (no overflow, no leaks, 0 console errors) |

## Defects found and fixed during this phase

1. Contradicting model claims shared a claim key and were merged into one candidate. The
   claimed value is now part of the key.
2. Packet trimming kept observations in storage order and dropped the evidence a domain
   needed. Domain-relevant kinds are now sent first.
3. A configuration could stay "connected" after its model or key changed. Connection-relevant
   changes now clear the test result.
4. Connection tests used a fixed 15 s timeout, too short for a local model loading from cold.
   They now use the configured timeout.
5. Ollama reasoning models returned empty content (output spent in "thinking"). Structured
   calls send `think: false`.
6. Ollama's default context could truncate prompts. The adapter now requests a sized
   `num_ctx`.
7. Review waves could not run longer than 60 s. `max_seconds` (≤ 900) is now accepted and
   the dashboard sends 600.

## Not verified

- External providers with real credentials (only mocked HTTP).
- LangSmith export against a live LangSmith service.
- `mistral:latest` within the 115 s per-call limit on this machine (timed out).
- The WSL production deployment was not rebuilt with this phase.
