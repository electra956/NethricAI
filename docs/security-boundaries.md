# Security boundaries, budgets, stop rules and failure states

## 1. Trust zones

| Zone | Trust | Contents | Can authorize? |
|---|---|---|---|
| Human principals | Trusted for their roles | analysts, approvers, reviewers, admins | Approvers/reviewers only, and only for others' work |
| Deterministic core | Trusted code | policy, approval, gate, audit, registries | Policy service only |
| **LLM zone** | **Untrusted output** | agents, planners, model responses | **No** |
| **Retrieved knowledge** | **Untrusted data** | RAG corpora, playbooks, CVE text | **No** |
| **Tool zone** | **Untrusted output** | handler output, HTTP responses, browser DOM | **No** |
| Targets | Hostile by assumption | in-scope apps, labs | No |

### 1.1 LLM trust boundary
- System instructions come only from `ReviewedPrompt` (content digest pinned at review).
- All other text enters through `PromptEnvelope.add_untrusted`. It is redacted, then
  fenced with a per-envelope nonce, and any spoofed closing fence is removed.
- Model output is parsed only into typed proposals (`ActionRequest`, draft findings).
  The model has no keys, no `SecretRef` resolution and no gate access.
- `PrincipalKind.AGENT` can never hold approval or review authority. `Principal.has_role`
  refuses those roles for non-humans even if they are misassigned.

### 1.2 Retrieved-knowledge boundary
- Knowledge is `UntrustedContent` with `SourceKind.RETRIEVED_KNOWLEDGE`. It informs
  reasoning but cannot change scope, capabilities, budgets or approvals.
- Corpora are curated per deployment and indexed per project namespace (pgvector, Phase 2+).
  Client content never enters a shared index.

### 1.3 Tool boundary
- Tools exist only as catalogued `Capability` records. Catalogued does not mean enabled.
  A handler can be registered only by an admin, only for a catalogued capability, and
  never for `ACTIVE_VALIDATION` unless the deployment flag is on (it is off in all
  shipped configs).
- Handler output is `UntrustedContent`. Handler exceptions become `FAILED` with only
  the exception *type* recorded, so messages that may contain secrets never reach the
  result.
- Network-capable handlers will reach targets only through the egress proxy (Phase 3).
  The proxy re-checks the resolved IP against the same boundary rules, which defends
  against DNS rebinding.

## 2. Data and secret boundaries

- `SecretRef` is an opaque handle. `InMemorySecretVault.resolve` requires the matching
  `project_id` and is callable only from the execution layer. Prompts reject `SecretRef`.
- Redaction (`redact_text`, `redact_value`) runs before audit storage, before prompt
  construction, and (in later phases) before logs, traces and exports. Pattern
  redaction is defence in depth. The primary control is never placing secrets in those
  structures at all.
- `DataHandling.external_processing_allowed` is `False` by default. Listing model
  providers without enabling external processing is a validation error. Trace export
  (LangSmith) is a separate opt-in and is always redacted.
- Project isolation: blob keys are namespaced `"{project_id}/{sha256}"`, and reads with
  another project id raise `ProjectIsolationError`. Postgres row-level isolation follows
  in Phase 2.
- Signing keys never appear in `repr`/`str`. Production loads them from a secret manager
  (`SigningKey.from_env`). Ephemeral keys are for development and tests only.

## 3. Execution budgets

`ExecutionBudget` has `max_requests`, `max_wall_seconds`, `max_tokens` and `max_tasks`.
Each must be `> 0` and at or below a hard ceiling (`MAX_*_CEILING`). There is no
"unlimited".
- Policy pre-checks that the request's `ResourceEstimate` fits the remaining budget.
- The gate **atomically consumes** the budget before running a handler. Concurrent
  decisions that each fit individually cannot jointly overrun the budget (tested).
- Budgets are keyed by `(engagement_id, version)`. A new engagement version starts a
  new ledger only after re-approval.

## 4. Stop rules

| Trigger | Effect |
|---|---|
| Global kill switch (`CancellationRegistry.kill_all`) | Policy returns only `KILL_SWITCH`. The gate refuses with `CANCELLED`. Running handlers see `should_stop()`. |
| Engagement cancelled / suspended / revoked | Policy denies. The gate re-checks status at execution time. Revoked engagements cannot be reactivated. |
| Task cancelled | Policy denies. A running handler observes `should_stop()` and the result is `CANCELLED`. |
| Budget would overrun | `BUDGET_EXHAUSTED` (policy) or `TaskStatus.BUDGET_EXHAUSTED` (gate) |
| Decision expired / replayed / forged / unbound | Gate refuses with `DENIED` |
| No handler for an allowed capability | `BLOCKED`: needs human attention, no fallback |
| Policy evaluation error | `DENY(internal_error)`, still audited |

Workflows (Phase 2+) must treat every terminal failure state as final for that request.
Retrying needs a **new** request and a new decision. Repeated denials for the same plan
step escalate to a human instead of looping.

## 5. Failure states

`TaskStatus`: `PLANNED → (AWAITING_APPROVAL) → AUTHORIZED → RUNNING → COMPLETED`.
Terminal failures: `DENIED`, `CANCELLED`, `BUDGET_EXHAUSTED`, `TIMED_OUT`, `FAILED` and
`BLOCKED`. Terminal states allow no transitions, and `RUNNING` is reachable only from
`AUTHORIZED`.

## 6. What these controls do not guarantee

- They do not guarantee the LLM never hallucinates. Evidence, limitations and
  independent review exist because it can.
- They do not guarantee absolute isolation. In-memory isolation is logical. Process,
  container and network isolation are added in later phases and are still not absolute.
- SHA-256 proves bytes are unchanged, not that evidence is correct or that an issue is
  exploitable.
- HMAC signatures are only as strong as key custody. Keys must live in a secret manager
  with separate access per service identity.
