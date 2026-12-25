# API reference

Generated from the running FastAPI application (`secassess.api.app`). Interactive documentation is served by the API itself at `/docs` (Swagger UI) and `/openapi.json`.

- **Base path:** `/api/v1` (plus `/health`, `/health/ready`, `/metrics`).
- **Authentication:** a session token from `POST /api/v1/auth/login`, sent as `Authorization: Bearer <token>`, or the HttpOnly session cookie set at login.
- **Authorization:**
  - Every route under `/api/v1/projects/{project_id}` requires membership of that project. A structural guard returns 404 to outsiders (ADR-054).
  - Role checks (analyst, approver, reviewer, admin) are enforced per route.
  - Actions that execute anything go through the policy service and the execution gate.
- **Routes:** 117 in total.

| Area | Method | Path | Summary |
|---|---|---|---|
| Administration (admin role) | `POST` | `/api/v1/admin/capabilities/{capability_id}/enable` |  |
| Administration (admin role) | `POST` | `/api/v1/admin/kill-switch` | Stop all execution now. One-way in a running process; it survives restarts and is |
| Administration (admin role) | `GET` | `/api/v1/admin/users` |  |
| Administration (admin role) | `POST` | `/api/v1/admin/users` |  |
| Administration (admin role) | `POST` | `/api/v1/admin/users/{user_id}/active` |  |
| Administration (admin role) | `POST` | `/api/v1/admin/users/{user_id}/revoke-sessions` |  |
| Administration (admin role) | `POST` | `/api/v1/admin/users/{user_id}/roles` |  |
| Authentication | `POST` | `/api/v1/auth/login` |  |
| Authentication | `POST` | `/api/v1/auth/logout` |  |
| Authentication | `GET` | `/api/v1/auth/me` |  |
| Authentication | `POST` | `/api/v1/auth/register` |  |
| Authentication | `GET` | `/api/v1/auth/status` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/citations/validate` |  |
| Knowledge Hub | `GET` | `/api/v1/knowledge/collections` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/collections` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/collections/{collection_id}/assignments` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/collections/{collection_id}/assignments/remove` |  |
| Knowledge Hub | `GET` | `/api/v1/knowledge/collections/{collection_id}/documents` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/collections/{collection_id}/documents` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/collections/{collection_id}/revoke` |  |
| Knowledge Hub | `GET` | `/api/v1/knowledge/documents/{document_id}` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/documents/{document_id}/approve` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/documents/{document_id}/delete` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/documents/{document_id}/reindex` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/documents/{document_id}/reject` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/documents/{document_id}/revoke` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/documents/{document_id}/skill-proposal` |  |
| Knowledge Hub | `GET` | `/api/v1/knowledge/graph/candidates` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/graph/edges/{edge_id}/review` |  |
| Knowledge Hub | `POST` | `/api/v1/knowledge/search` |  |
| Model providers | `GET` | `/api/v1/models/providers` |  |
| Policy status | `GET` | `/api/v1/policy/status` |  |
| Projects | `GET` | `/api/v1/projects` |  |
| Projects | `POST` | `/api/v1/projects` |  |
| Projects | `GET` | `/api/v1/projects/{project_id}` |  |
| Projects | `PATCH` | `/api/v1/projects/{project_id}` |  |
| projects: audit | `GET` | `/api/v1/projects/{project_id}/audit` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/credentials` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/session-requests/{request_id}/approve` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/session-requests/{request_id}/open` |  |
| projects: browser | `GET` | `/api/v1/projects/{project_id}/browser/sessions` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/sessions/{session_id}/authenticated` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/sessions/{session_id}/click` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/sessions/{session_id}/fill` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/sessions/{session_id}/logout` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/sessions/{session_id}/navigate` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/browser/sessions/{session_id}/snapshot` |  |
| projects: browser | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/browser/session-requests` |  |
| projects: engagements | `GET` | `/api/v1/projects/{project_id}/engagements` |  |
| projects: engagements | `POST` | `/api/v1/projects/{project_id}/engagements` |  |
| projects: engagements | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}` |  |
| projects: coverage | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/coverage` |  |
| projects: coverage | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/coverage/{feature_id}/{test_case_id}` |  |
| projects: coverage | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/coverage/{feature_id}/{test_case_id}/history` |  |
| projects: evidence | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/evidence` |  |
| projects: findings | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/findings` |  |
| projects: findings | `GET` | `/api/v1/projects/{project_id}/findings/{candidate_id}` |  |
| projects: findings | `POST` | `/api/v1/projects/{project_id}/findings/{candidate_id}/audit` |  |
| projects: findings | `POST` | `/api/v1/projects/{project_id}/findings/{candidate_id}/review` |  |
| projects: mapping | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/mapping/corrections` |  |
| projects: mapping | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/mapping/corrections` |  |
| projects: mapping | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/mapping/features` |  |
| projects: mapping | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/mapping/features/{feature_id}` |  |
| projects: mapping | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/mapping/graph` |  |
| projects: agent models | `GET` | `/api/v1/projects/{project_id}/agents/models` | Model-capable agents with mode, assigned model, state and token usage (Phase 11.1) |
| projects: agent models | `PUT` | `/api/v1/projects/{project_id}/agents/{agent_id}/model` | Set `rules`, `inherit` or `explicit` (+ `config_id`); admin role required (Phase 11.1) |
| projects: agent models | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/llm/calls` | Sanitized model call records: ids, status, duration, tokens; never prompts or outputs (Phase 11.1) |
| projects: orchestrator | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/orchestrator/runs` |  |
| projects: orchestrator | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/orchestrator/runs` |  |
| projects: orchestrator | `GET` | `/api/v1/projects/{project_id}/orchestrator/runs/{run_id}` |  |
| projects: orchestrator | `POST` | `/api/v1/projects/{project_id}/orchestrator/runs/{run_id}/approve` |  |
| projects: orchestrator | `POST` | `/api/v1/projects/{project_id}/orchestrator/runs/{run_id}/cancel` |  |
| projects: orchestrator | `POST` | `/api/v1/projects/{project_id}/orchestrator/runs/{run_id}/pause` | Stop a running run at its next node boundary (human analysts only) |
| projects: orchestrator | `POST` | `/api/v1/projects/{project_id}/orchestrator/runs/{run_id}/reject` |  |
| projects: orchestrator | `POST` | `/api/v1/projects/{project_id}/orchestrator/runs/{run_id}/resume` |  |
| projects: workflow | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/workflow/architecture` | Workflow nodes and edges with runtime maturity |
| projects: workflow | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/workflow/events` | Ordered workflow events (`after`, `limit`, `correlation_id`) |
| projects: workflow | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/workflow/state` | Latest event per node, counters and runs (refresh recovery) |
| projects: workflow | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/workflow/stream` | Server-Sent Events; resumes after `Last-Event-ID` |
| projects: overview | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/overview` |  |
| projects: recon | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/recon/imports` |  |
| projects: recon | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/recon/observations` |  |
| projects: recon | `GET` | `/api/v1/projects/{project_id}/recon/observations/{observation_id}/verify` |  |
| projects: reports | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/reports` |  |
| projects: reports | `GET` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/reports` |  |
| projects: reports | `GET` | `/api/v1/projects/{project_id}/reports/{report_id}/download` |  |
| projects: reports | `GET` | `/api/v1/projects/{project_id}/reports/{report_id}/validate` |  |
| projects: reviews | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/reviews/waves` |  |
| projects: status | `POST` | `/api/v1/projects/{project_id}/engagements/{engagement_id}/status` |  |
| projects: events | `GET` | `/api/v1/projects/{project_id}/events` |  |
| projects: events | `GET` | `/api/v1/projects/{project_id}/events/stream` |  |
| projects: members | `GET` | `/api/v1/projects/{project_id}/members` |  |
| projects: members | `POST` | `/api/v1/projects/{project_id}/members` |  |
| projects: memory | `GET` | `/api/v1/projects/{project_id}/memory` |  |
| projects: memory | `POST` | `/api/v1/projects/{project_id}/memory` |  |
| projects: memory | `POST` | `/api/v1/projects/{project_id}/memory/{memory_id}/revalidate` |  |
| projects: memory | `POST` | `/api/v1/projects/{project_id}/memory/{memory_id}/review` |  |
| projects: memory | `POST` | `/api/v1/projects/{project_id}/memory/{memory_id}/revoke` |  |
| projects: memory | `POST` | `/api/v1/projects/{project_id}/memory/{memory_id}/versions` |  |
| projects: models | `GET` | `/api/v1/projects/{project_id}/models` |  |
| projects: models | `POST` | `/api/v1/projects/{project_id}/models` |  |
| projects: models | `PATCH` | `/api/v1/projects/{project_id}/models/{config_id}` |  |
| projects: models | `DELETE` | `/api/v1/projects/{project_id}/models/{config_id}` |  |
| projects: models | `POST` | `/api/v1/projects/{project_id}/models/{config_id}/test` |  |
| projects: tasks | `GET` | `/api/v1/projects/{project_id}/tasks` |  |
| Recon modules | `GET` | `/api/v1/recon/modules` |  |
| Prompt & skill registries | `POST` | `/api/v1/registries/skill/{entry_id}/ground` |  |
| Prompt & skill registries | `GET` | `/api/v1/registries/{kind}` |  |
| Prompt & skill registries | `POST` | `/api/v1/registries/{kind}` |  |
| Prompt & skill registries | `GET` | `/api/v1/registries/{kind}/{entry_id}` |  |
| Prompt & skill registries | `POST` | `/api/v1/registries/{kind}/{entry_id}/{version}/review` |  |
| Test-case catalog | `GET` | `/api/v1/testcases` |  |
| Test-case catalog | `GET` | `/api/v1/testcases/{test_case_id}` |  |
| Test-case catalog | `GET` | `/api/v1/testcases/{test_case_id}/references` |  |
| Health | `GET` | `/health` |  |
| Health | `GET` | `/health/ready` |  |
| Metrics (token-gated) | `GET` | `/metrics` |  |

### Phase 11.1 request changes

- `POST/PATCH /api/v1/projects/{project_id}/models[/{config_id}]` accept `max_output_tokens`
  (64–8192), `timeout_seconds` (1–300) and `token_budget` (optional; PATCH also
  `clear_token_budget`). Responses add those fields and `tokens_used`. Changing the model
  name, endpoint, API version or key clears the last connection-test result.
- `POST .../reviews/waves` accepts `max_seconds` (wave wall time, default 60, at most 900).
- Details: [LLM_INTELLIGENCE.md](LLM_INTELLIGENCE.md).
