# secassess

Policy-governed, evidence-first assistant for **authorized** web application, API and AI
application assessments. LLM agents can propose work, but a deterministic, default-deny
policy service decides it. Every action is scope-checked, budgeted, auditable and
cancellable.

- Contract: [CLAUDE.md](CLAUDE.md)
- Status: [PHASE_HANDOFF.md](PHASE_HANDOFF.md)
- Docs: [docs/](docs/)

Current status: Phase 6 (LangGraph orchestrator with dynamic, policy-bounded planning) is complete; see
[PHASE_HANDOFF.md](PHASE_HANDOFF.md). Workers are disabled by default, every capability
starts disabled, and no active-validation capability exists.
