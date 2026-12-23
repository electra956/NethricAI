# Nethric AI (secassess)

Policy-governed, evidence-first assistant for **authorized** web application, API and AI
application assessments. LLM agents can propose work, but a deterministic, default-deny
policy service decides it. Every action is scope-checked, budgeted, auditable and
cancellable.

- Contract: [CLAUDE.md](CLAUDE.md)
- Status: [PHASE_HANDOFF.md](PHASE_HANDOFF.md)
- Docs: [docs/](docs/)
- Demo: [DEMO_GUIDE.md](DEMO_GUIDE.md) (clean-start, end-to-end demonstration on a
  simulated lab application)

- Deploy and operate: [docs/deployment.md](docs/deployment.md),
  [docs/incident-response.md](docs/incident-response.md), [docs/rollback.md](docs/rollback.md)

Current status: Phase 9 (enterprise security, evaluations and deployment) produced a
**release candidate**. It is not production-ready: an independent security review and
the CI, container and PostgreSQL verification are still outstanding (see
[PHASE_HANDOFF.md](PHASE_HANDOFF.md)). Workers are disabled by default, every capability
starts disabled, and no active-validation capability exists.
