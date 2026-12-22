# Phase 1 acceptance criteria

Run from `backend/`: `uv run pytest`, `uv run mypy`, `uv run ruff check src tests`.

| # | Criterion | Evidence |
|---|---|---|
| A1 | Architecture, boundaries and data flow are documented | `docs/architecture.md`, `docs/security-boundaries.md` |
| A2 | STRIDE threat model with controls mapped to tests | `docs/threat-model.md` |
| A3 | Decision log, roadmap and handoff exist | `docs/decisions.md`, `docs/roadmap.md`, `PHASE_HANDOFF.md` |
| A4 | Typed contracts for project, approved engagement, task, capability, authorization decision, observation, evidence, review, finding and audit event | `backend/src/secassess/contracts/`, `tests/test_contracts.py`, mypy strict clean |
| A5 | Central default-deny policy service; evaluation errors deny | `policy/service.py`; `test_evaluation_fault_is_deny` |
| A6 | Shipped configuration denies everything (workers disabled) | `test_phase1_denies_everything_even_a_perfect_request`, `test_phase1_config_never_reaches_handler`, `test_health_and_status_report_disabled` |
| A7 | Negative authorization tests pass for engagement, capability, requester, target, scope, network, budget, cancellation, kill switch and approvals | `tests/test_policy_negative.py`, `tests/test_scope.py` |
| A8 | **Nothing can act without a valid policy decision**: forged, tampered, unbound, expired, replayed, non-allow decisions and missing handlers never reach a handler | `tests/test_execution_gate.py` (spy call counts) |
| A9 | Independent audit identity; tamper-evident chain; redacted details | `tests/test_audit_evidence.py` |
| A10 | Evidence provenance + SHA-256 integrity, with byte-only semantics stated | `contracts/evidence.py` `INTEGRITY_SCOPE_NOTE`; evidence tests |
| A11 | Secrets kept out of prompts and logs; untrusted content fenced; keys hidden | `tests/test_redaction_boundary.py` |
| A12 | Active security validation not enabled and not enable-able | `test_active_validation_cannot_be_enabled_or_wired`, ADR-007 |
| A13 | No shell/raw-network tooling in the codebase; module boundaries hold | `tests/test_api_and_boundaries.py` |
