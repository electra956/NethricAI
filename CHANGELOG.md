# Changelog

All notable changes. Versions follow semantic versioning while in 0.x: minor versions
may change behaviour; every schema change ships with a migration and a downgrade.

## [Phase 11.1] - unreleased (on top of 0.10.0rc1)
### Added
- LLM intelligence layer (ADR-065): optional per-agent model assignment for the 11 specialist
  reviewers (rules, project default or a specific model), a structured model client with JSON
  schema validation, consent checks, token budgets and sanitized telemetry, and
  model-assisted specialists whose claims go through the independent verifier.
- API: `GET/PUT .../agents/models`, `.../agents/{agent_id}/model`, `GET .../llm/calls`;
  model configs gain `max_output_tokens`, `timeout_seconds`, `token_budget`, `tokens_used`;
  review waves accept `max_seconds`.
- Migration `0010` (`agent_model_assignments`, `llm_calls`); reviewed prompt
  `evidence_reviewer_system@1.0.0`; agent definition `evidence_reviewer_agent@1.1.0`.
- Dashboard: model state and admin assignment in Agents › Registry, model limits in
  Admin › Models, "Model call" feed category.
- `scripts/llm_demo.py`: rule-based vs model-assisted vs verification demonstration;
  structured mock models (`mock-evidence-v1`, `mock-invalid-json`, `mock-extra-fields`).
### Changed
- Changing a model configuration's name, endpoint, API version or key clears its test result.
- Connection tests use the configuration's timeout (default 15 s).
- Ollama structured calls send `format: json`, `think: false` and a sized context window.

## [Phase 10.6] - unreleased (on top of 0.10.0rc1)
### Added
- Command Center home: assessment journey from recorded data, compact live agent workflow,
  run control (start, pause, resume, stop), specialist-domain review waves, KPIs, findings by
  severity, scope and model summaries, and a filterable live activity feed.
- Seven workspaces with tabs (Command Center, Recon, Application Map, Agents, Findings &
  Reports, Knowledge, Admin); every earlier screen is kept as a tab.
- Agent Registry (read-only), Recon Intelligence tab, agent detail drawer.
- Management demo: replay of a recorded isolated-lab run under a "SIMULATED DEMO" banner,
  with no API calls (ADR-064).
- Assessment wizard checks URLs and the authorization reference on the step where they are entered.
### Changed
- Status colours: running is purple, queued blue, blocked red; design tokens per the brief.
- Inferred map features are labelled "inferred · hypothesis".
- No backend changes.

## [Phase 10.5] - unreleased (on top of 0.10.0rc1)
### Added
- Live Workflow visualizer (dashboard → Plan → Live Workflow): React Flow diagram driven by
  real execution events, with Architecture, Live execution and Execution replay modes,
  status labels and icons, animated active edges, parallel specialist branches, feedback
  loops, an agent registry, a detail panel and a chronological feed; SVG and JSON export.
- Workflow event telemetry (`workflow_events`, migration `0009`): orchestrator node
  events, review-wave task events and a projection of committed audit events; REST history,
  state and a Server-Sent Events stream with `Last-Event-ID` resume (ADR-063).
- Orchestrator **pause** at node boundaries (`POST …/orchestrator/runs/{id}/pause`,
  human analysts only) and `RunStatus.PAUSED`.
- Frontend unit tests (Vitest 3.2.4, dev-only).
### Fixed
- Import-order lint in `registries/service.py`.

## [0.10.0rc1] - unreleased (release candidate)
### Added
- `nethric-ai` CLI (doctor, setup, start, stop, restart, status, logs, update, backup,
  restore, support-bundle, config, uninstall, version), versioned compose profiles, an
  isolated demo project, a first-run wizard, and release, SBOM, signing and provenance
  pipelines.
- Apache-2.0 `LICENSE` and `NOTICE`; `SECURITY.md`; `SUPPORT.md`.
- Installation guide, generated CLI reference, website source, accessibility and
  localization readiness, and the release-readiness report.
### Changed
- Images: OCI labels; non-root `/var/lib/nethric` for LangGraph checkpoints.
- `scripts/demo_lab.py`: `--host` option for the containerized demo.

## [0.9.0] - not released (Phase 9)
### Security
- Closed registration, login throttling, server-side session revocation, Strict/Secure
  cookies and security headers.
- Structural project guard on every project route.
- Append-only audit table; persistent kill switch.
- Production configuration guard; egress allow-list for model, embedding and trace data.
- Contradictory evidence is recorded and refused, never merged away.
- Dependency upgrades: cryptography 51.0.1 and pypdf 7.4.2 (advisories fixed).
### Added
- Operator CLI (`scripts/ops.py`), evaluation suites with owner-confirmed gates,
  production container profiles, CI/CD with supply-chain checks.

## [0.8.0] - not released (Phase 8)
- Integrated dashboard, demo lab, DOCX reports, role management.
