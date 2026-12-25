# LLM intelligence layer (Phase 11.1)

Phase 11.1 lets the 11 specialist review agents use a language model, one agent at a time,
when an administrator assigns one. Every other agent stays rule-based. A model can only
**propose** candidate findings. Each claim is re-checked against stored evidence by the
existing independent verifier, and only a human reviewer can confirm a finding.

Decision record: ADR-065. Acceptance: `docs/acceptance/phase-11.1.md`.
Demo evidence: `docs/demo/llm/`.

## 1. Repository audit (before changes)

| Area | State before 11.1 |
|---|---|
| Provider adapters | Implemented: OpenAI, Anthropic, Gemini, Azure OpenAI, Ollama, OpenAI-compatible, plus a deterministic mock (`models/adapters.py`) |
| Gateway | Implemented: external-processing consent, vault-resolved keys, redacted errors, audit. `invoke_envelope` existed but **nothing called it** except connection tests |
| Prompt boundary | Implemented: `PromptEnvelope` keeps reviewed instructions in the system part and fences redacted untrusted data with a per-call nonce |
| Prompt builder | Implemented for the orchestrator and recon roles: reviewed prompts, reviewed SKILL.md versions and cited RAG chunks, with a manifest |
| Orchestrator model hook | Present (`model=` parameter, validated proposals) but **not wired** in the platform |
| Specialists | Rule-based. Strict `RawResult` contract (`extra="forbid"`); the verifier re-reads the stored observation for every assertion |
| LangChain / LangGraph | LangGraph drives the orchestrator; `langchain-core` is used only for run config. No LangChain chat models are used |
| LangSmith | Opt-in, redacted run tracing for the orchestrator |
| Missing | Per-agent assignment, structured-output client, token accounting and budgets for model calls, per-config timeout and output limits, an evidence-reviewer prompt, LLM execution events |

## 2. Architecture

```
specialist review wave (approved evidence.review action, policy + execution gate)
  └─ ModelAssistedSpecialist (wraps each rule-based specialist)
       1. rules review → baseline RawResult (always)
       2. AgentModelService.resolve(project, agent) → rule_based | usable model | unavailable
       3. PromptBuilder(role="evidence_reviewer"): global_system + evidence_reviewer_system
          + reviewed evidence-review SKILL.md + task instructions        (trusted, system part)
          review packet: features, objectives, observations, citations   (untrusted, fenced)
       4. StructuredModelClient.generate(schema=ModelReviewOutput)
            consent → budgets → ModelGateway.invoke_envelope → JSON → schema validation
            → llm_calls row + workflow event + optional LangSmith run
       5. keep candidates whose observation, evidence, feature and objective exist in the packet;
          convert them to RawCandidate with one Assertion each
       6. return rules + model candidates (or rules + a note if the model was not usable)
  └─ ReviewWaveRunner validates RawResult → FindingService.submit → independent verifier
```

New code: `backend/src/secassess/intelligence/` (`schemas.py`, `assignments.py`,
`client.py`, `specialist.py`) and `api/intelligence_routes.py`. Changes elsewhere: the gateway
timeout and JSON mode, the prompt builder role and skill override, Ollama options, the
structured mock models, the workflow catalog model text, migration `0010`, and
`prompts/evidence_reviewer_system.md`.

### Model states

| State | Meaning | Called? |
|---|---|---|
| `rule_based` | No model assigned (default for every agent) | No |
| `connected` | Assigned model passed its last connection test | Yes |
| `configured_untested` | Assigned model has never been tested | Yes |
| `unavailable` | Assigned model missing, disabled, or failed its last test | No; rules only, reported |

Changing a configuration's model name, endpoint, API version or key clears its test result,
so "connected" always refers to the current settings.

### Structured output

`ModelReviewOutput`:
- `observation_summary`, `evidence_refs`, `confidence`;
- `missing_information`, `recommended_objectives`, `limitations`;
- up to 10 `candidates`, each naming `feature_id`, `test_case_id`, `observation_id`,
  `evidence_id`, `attribute`, `equals`, plus severity with justification, confidence and
  uncertainty.

Unknown fields are rejected, so an output containing `action`, `confirm`, `scope` or a tool
call fails validation. Output that is not a JSON object, or that fails the schema, is
recorded as `invalid_output` and the agent falls back to its rules.

Accepted candidates get the claim key `llm:<domain>:<observation>:<attribute>=<value>`. The
value is part of the key so that two contradicting claims are never merged into one
candidate. Testing found that bug before release; it is fixed.

## 3. Configuration

### Model limits

Admin › Models › Add Model Provider. Stored in `settings_json`:

| Setting | Default | Bounds | Effect |
|---|---|---|---|
| Max output tokens | 1024 | 64–8192 | `max_tokens` / `num_predict` per call |
| Timeout | 60 s | 1–300 s | Per-call HTTP timeout; also used by the connection test |
| Token budget | none | ≥ 1 | Total tokens this configuration may use in its project |

The engagement's token budget (`ExecutionBudget.max_tokens`) always applies as well. It is
checked against the durable call records and the policy service's in-memory ledger before
every call. Cost in currency is **not** estimated, because no price data is stored.

### Assigning a model to an agent

Admin role, in Agents › Registry: pick **Rules only**, **Project default** or a specific
configuration in an agent's Model column. API: `PUT /api/v1/projects/{pid}/agents/{agent_id}/model`.

### Data handling

| Provider | What is required |
|---|---|
| Local (`mock`, `ollama`, or a loopback `openai_compatible` URL) | No consent; no data leaves the machine |
| External | All three: project "External LLM: Allowed", engagement `external_processing_allowed`, and the provider on the engagement's `allowed_model_providers` list |

In production, an external host must also be in `SECASSESS_ALLOWED_EGRESS_HOSTS`. The
gateway re-checks project consent.

### Review wave time

Model calls take seconds to minutes. The Command Center and Findings view now start waves
with `task_timeout_s=120` and `max_seconds=600`, the existing upper bounds. The API accepts
`max_seconds` up to 900.

### Optional LangSmith

Set `SECASSESS_TRACE_EXPORT=langsmith` and enable trace export on the engagement. Each call
then exports one run with:
- agent id, provider and model;
- status, error kind and output status;
- duration and token counts.

Prompts, outputs, reasoning and credentials are never exported. The export host must pass
the egress allow-list, otherwise nothing is sent.

## 4. API

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/projects/{pid}/agents/models` | Project members |
| PUT | `/api/v1/projects/{pid}/agents/{agent_id}/model` | Admin; body `{"mode": "rules"\|"inherit"\|"explicit", "config_id"?}`; 422 for non-specialists or another project's config |
| GET | `/api/v1/projects/{pid}/engagements/{eid}/llm/calls` | Sanitized call records |
| POST/PATCH | `/api/v1/projects/{pid}/models[/{id}]` | New fields: `max_output_tokens`, `timeout_seconds`, `token_budget` (`clear_token_budget` on PATCH); responses add `tokens_used` |
| POST | `/api/v1/projects/{pid}/engagements/{eid}/reviews/waves` | New field: `max_seconds` |

All routes sit behind the project guard: outsiders get 404.

## 5. Observability

Every call produces three records:

1. **`llm_calls` row:** id, agent, configuration, provider and model, status, error kind,
   output status, duration, prompt and completion tokens, wave id.
2. **Workflow event** `llm.call` on the agent's node: "Model request" (running), then "Model
   ok · N tok" or the failure status. It appears in the activity feed under the **Model call**
   event type.
3. **Audit event** `model.invoked` (`ok` or `failed`): agent id, call id, prompt digest and
   token counts; for failures, the error kind.

Statuses: `ok`, `invalid_output`, `error` (with `timeout`, `auth_failed`, `rate_limited`,
`provider_error`, …), `blocked` (consent missing), `budget_exhausted`, `unavailable`,
`cancelled`.

For Ollama:
- structured calls send `format: "json"` and `think: false`, so reasoning models answer
  directly instead of spending the output budget in a hidden "thinking" field;
- the adapter requests a context window sized to the prompt, so long prompts are not
  silently truncated.

## 6. Demonstration

```bash
cd backend
uv run python scripts/llm_demo.py                                       # deterministic mock
uv run python scripts/llm_demo.py --provider ollama --model qwen3.5:2b  # real local model
```

What the script does:
- runs the isolated-lab demo workflow (simulated target, in-process browser driver);
- assigns the model to the Configuration Agent;
- runs one more configuration review;
- prints three views: rule-based candidates, the model-assisted call and candidates, and
  the verifier's verdicts.

Only local providers are offered.

Recorded results (in `docs/demo/llm/`, 2026-12-25, this workstation):

| Run | Model call | Model candidates | Verifier |
|---|---|---|---|
| Rule-based baseline | none | 10 configuration candidates (missing CSP / X-Frame-Options) | 8 verified, 1 needs more evidence, 1 confirmed earlier by human review |
| `mock-evidence-v1` | ok, valid, 3,250 + 355 tokens | 2 (one supported, one deliberately contradicting) | supported: **verified**; contradicting: **rejected** (`state is 'missing', not 'present'`) |
| `ollama / qwen3.5:2b` | ok, valid, 93 s, 4,587 + 1,161 tokens | 2 | both **rejected**: the model claimed `header == None` and `header == 'nosniff'`; stored values were `'permissions-policy'` and `'x-content-type-options'` |

The real model's claims read plausibly but did not match the stored evidence. Independent
verification is what prevents such output from becoming a finding.

`mistral:latest` (7B) was also tried. On this machine it processes about 85 prompt tokens
per second and timed out within the 115 s per-call limit.

## 7. Tests

| Suite | Result |
|---|---|
| `tests/test_phase11_1_llm.py` | **15 passed**, 1 skipped |
| Live smoke test (`SECASSESS_LIVE_MODEL_PROVIDER=ollama SECASSESS_LIVE_MODEL_NAME=qwen3.5:2b`) | passed |
| Full backend suite | 343 passed, 1 skipped (the live test) |
| Frontend | 33 tests pass |

The Phase 11.1 tests cover:
- the mock provider and structured output;
- invalid JSON and schema-rejected output (extra `action` field);
- timeout and authentication failure;
- an unavailable model that is never called;
- engagement and per-config token budgets enforced before the call;
- external providers blocked without consent and never contacted;
- a secret never stored or echoed, even when the provider returns it in an error;
- untrusted packet data never in the system part;
- review waves still requiring the approved capability;
- admin-only assignment and project isolation (404 / 422);
- workflow architecture showing the model state.

## 8. Limitations

- Only the 11 specialist reviewers can use a model. The orchestrator's model hook stays
  unwired, and recon, mapping, planning, verification, audit and reporting are rule-based.
- Model candidates are only as good as the model. In the recorded real run, every model
  claim failed verification. Nothing here claims model accuracy.
- Duplicates: a model candidate and a rule candidate about the same observation stay two
  candidates if their claim keys differ.
- Packet trimming: the review packet is capped at 8,000 characters and 80 observations,
  domain-relevant kinds first. Very large engagements send a subset; the agent's note says
  how many observations were sent.
- No retries: an invalid reply is rejected, not repaired.
- No currency cost estimate. Token budgets only.
- Model configuration create, update and delete still require only project membership, as
  before. Per-agent assignment requires the admin role.
- External providers were tested with mocked HTTP only. No external provider was called
  with real credentials.
