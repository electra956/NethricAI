# Roadmap

Each phase ends at an acceptance checkpoint. If a checkpoint fails, record the blocker
in `PHASE_HANDOFF.md` and stop. Do not weaken controls to pass.

| Phase | Theme | Key deliverables | Acceptance (summary) |
|---|---|---|---|
| **1** ✅ | Architecture and security foundations | contracts, default-deny policy, gate, approvals, budgets, stop rules, audit chain, evidence integrity, redaction, prompt boundary, docs | negative authorization tests pass; nothing acts without a valid decision |
| 2 | Persistence, identity and API | PostgreSQL + Alembic schemas for all contracts; durable append-only audit with anchored head; human authn (OIDC) and per-project RBAC; secret manager integration; write API for projects/engagements/approvals; Typer CLI; Docker Compose (api, postgres); pip-audit in CI | contract round-trip tests on Postgres; cross-project isolation tests at DB level; audit survives restart and verifies |
| **3** ✅ | Recon Agent & browser workspace | Recon Agent (7 network-free modules) as `inventory.import`; analyst-led Playwright workspace as `mapping.browser_snapshot` with per-request guard; evidence + observation pipeline with audit-anchored integrity; lab demo fixture. **Deferred:** egress proxy (pinned IPs, per-host rate limits), `mapping.http_fetch` handler, UI panels | redirect/boundary/rebinding negative tests; session expiry, exclusions, cancellation, tampering; budgets enforced per request (see `docs/acceptance/phase-3.md`) |
| 4 | Agents and workflows | LangGraph planner proposing `ActionRequest`s; prompt registry with review workflow; model adapter enforcing `DataHandling`; redacted tracing (opt-in); React UI for approvals, evidence and the mapping graph (React Flow) | prompt-injection evaluation suite; agent cannot exceed policy in adversarial tests; reproducible eval runs |
| 5 | Knowledge, review and reporting | pgvector per-project indexes; curated knowledge; review workflow; python-docx reports containing only reviewed findings with limitations and integrity notes | report golden tests; reviewer-independence tests; no secrets in exports |
| 6 | Isolated lab validation | lab environment definition (network-isolated Compose); `ACTIVE_VALIDATION` capabilities under ADR; lab-only enablement | proof that lab capabilities cannot reach non-lab hosts; deny in production configs |
| Future | APK and binary analysis | separate ADR and threat model | – |

Optional services: Redis (queues/rate limits, Phase 3 if needed), Neo4j (attack-surface
graph, only if Postgres graph queries prove insufficient), and LangSmith (redacted,
opt-in). Each needs an ADR.
