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
- Network-capable handlers will reach targets only through the egress proxy (still
  pending). Until then the browser guard pre-checks resolved IPs in production (ADR-019;
  TOCTOU-limited defence in depth).

### 1.4 Recon and browser-workspace boundary (Phase 3)
- Recon modules are pure functions over imported records. They never resolve DNS, probe
  ports or send requests. Imports run as `inventory.import` through policy and the gate.
- Observations are untrusted data with `authorized_target=False`. Scope status is a
  label. Only a new, human-approved engagement version widens scope.
- A browser session is opened by a gate-executed, human-approved `mapping.browser_snapshot`
  decision (ADR-017). Every browser request is re-checked by the guard and audited,
  including each redirect hop, sub-resource, popup and analyst-typed URL. WebSockets,
  service workers and downloads are refused.
- Capture is minimal: sanitized URL (no credentials, fragment or query values), response
  status and allowlisted header values, cookie names and flags only, and form schema only.
  No field values, request header values, cookie values or storage state are captured.
- Secrets typed into the browser come from `SecretRef` handles that the project-bound
  vault resolves, or from transient analyst input. They are never logged or stored.
- Each session/test role gets a fresh context. Contexts close on logout, expiry,
  cancellation, kill switch, engagement suspension and shutdown. Sessions do not survive
  a restart.

### 1.5 Mapping and coverage boundary (Phase 4)
- The application graph is derived data. `basis=inferred` items (feature classification,
  workflows, requirements only suggested by authenticated access, endpoints known only from
  JavaScript strings) are never presented as facts.
- Analyst corrections can override inferences, never observed facts, and are append-only
  and audited. Agents cannot correct mappings or record coverage.
- Captures whose evidence no longer matches its SHA-256 are excluded from the graph.
- Test cases are review objectives without payloads. Coverage changes are bookkeeping
  only and never trigger actions. Results need verified evidence, and unknown is never
  counted as passed.

### 1.6 Knowledge and memory boundary (Phase 5)
- Retrieved knowledge (`SourceKind.RETRIEVED_KNOWLEDGE`) is untrusted data. It reaches
  prompts only through `build_agent_context` → `PromptEnvelope.add_untrusted`, fenced and
  cited, with instruction-like text flagged. No document field can grant tools,
  capabilities, scope or approvals; unknown metadata fields are rejected.
- Retrieval filters by permission *before* ranking: GLOBAL, PROJECT (members) or PRIVATE
  (owner only). Only APPROVED documents in ACTIVE collections are returned. Agents see only
  collections assigned to them for one project.
- Extracted knowledge-graph relationships and knowledge-derived skill versions are drafts
  or candidates until an independent human review. Only approved items ground objectives
  or reach Neo4j.
- Chunks with suspicious instructions stay searchable (flagged) but are never offered as
  objective references.
- Memory is human-written, project-scoped, private by default and reviewed. Payload and
  evasion content is refused. Recalled findings need current evidence and are never
  auto-confirmed.
- External embedding providers never receive private content, content from collections
  that do not allow it, or content from projects without external processing (queries
  included).

### 1.7 Orchestrator boundary (Phase 6)
- The orchestrator is an agent principal. It delegates analyst-supplied inventory to the
  Recon Agent (policy + gate) and submits follow-up `ActionRequest`s to the policy
  service. Follow-ups that reach ALLOW are executed by the analyst, never by the
  orchestrator.
- Before every graph node it re-checks the kill switch, cancellation, the immutable
  authorization reference (engagement id, version, pinned digest), the engagement window
  and its step budget.
- Planner output, including any model output, is a proposal checked by `PlanValidator`:
  closed task kinds, run sources only, in-scope targets only, allowed capability only, no
  extra fields. There is no shell, generic network or exploitation task kind.
- Human approvals are signed `ApprovalRecord`s from humans, stored in a durable inbox,
  and verified by the policy service at resume (expired or mismatched approvals are
  stale).
- Prompts are composed from reviewed, digest-verified prompts and skills. Knowledge and
  task state are fenced untrusted data, and every build is recorded in a manifest.
- LangChain auto-tracing is disabled. Export happens only through the redacted opt-in
  tracer, when both the deployment and the engagement allow it.

### 1.8 Review, verification and audit boundary (Phase 7)
- Specialist agents see only a `ReviewPacket` (approved, integrity-checked, in-scope
  evidence; features; expected behaviour; reviewed skills; assigned knowledge; observed
  impact). They have no tools, and any extra field in their result is rejected.
- A review wave is an approved `evidence.review` action with shared budgets, timeouts and
  cancellation. It never executes validation; lab validation is only flagged.
- The deterministic verifier must pass every check, including assertion truth and support
  for impact and severity, before an independent auditor (never the originating agent) can
  accept a candidate. A different human reviewer, with a severity justification, confirms
  it.
- Audit decisions and candidates are anchored in the audit chain; edits are detected.
  When the audit log is unavailable, finding state never changes.

### 1.9 Reporting, role and demo boundary (Phase 8)
- **Reports:**
  - A report is an approved `report.docx` action: disabled by default, enabled by an
    admin, a human analyst only, and the engagement must approve the `reporting` category.
  - It reads stored records only, never evidence bytes or target content.
  - Every string is redacted. The document is validated against its model before
    storage, so a failed validation stores nothing.
  - Unconfirmed candidates appear only in their own section.
- **Roles:**
  - Role management is admin-only, audited, and never self-applied.
  - Each request's effective roles are the intersection of the token's roles and the
    stored roles, so revocation is immediate and grants need a new sign-in.
- **Demo lab:**
  - The demo lab is an `isolated_lab` engagement with lab host `127.0.0.1` only.
  - Its permissive configuration (workers on, capabilities enabled) is built in the demo
    script, never in shipped configuration.
  - Demo credentials are throwaway and recreated on reset.

### 1.10 Deployment, identity and operations boundary (Phase 9)
- **Production guard:** the production profile refuses to start with unsafe
  configuration: missing keys, non-PostgreSQL database, open registration, insecure
  cookies, localhost CORS, or unacknowledged workers.
- **Project boundary:** it is a structural dependency on every `{project_id}` route. It
  runs before body validation and handler code, and outsiders get 404.
- **Identity:**
  - Only admins create accounts after bootstrap.
  - Login is throttled per account and per client.
  - Logout, sign-out-everywhere and deactivation revoke tokens server-side.
  - Role revocation is immediate.
- **Audit storage:** the audit table rejects UPDATE and DELETE in the database. The signed
  chain plus exports remain the tamper evidence.
- **Kill switch:** it persists across restarts and is released only offline by an
  operator.
- **External data flows:** model, embedding and trace calls need the project's consent and
  (in production) an allow-listed host. Containers have no other egress route.
- **Retention:** it deletes evidence bytes only, and is audited first.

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
| Browser session TTL / idle TTL / approval expiry reached | Guard blocks; context closed; `SessionStatus.EXPIRED` |
| Application session expired (401/419/440 or bounced to login) | `AuthState.EXPIRED`: analyst may only head to login/MFA/logout paths until they re-attest |
| 429 / WAF block observed | Host backoff (≥60s, ≤1h, honours `Retry-After`): requests blocked and audited, never retried around |
| Guard/driver fault | Request aborted (deny) |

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
