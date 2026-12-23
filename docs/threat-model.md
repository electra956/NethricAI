# STRIDE threat model (Phase 1 baseline)

Scope: the deterministic core plus the planned LLM, tool, browser and storage zones.
**Status** shows what is enforced and tested **now** (✅), what is designed with
enforcement in a named later phase (🔜), and residual risk (⚠️).

## Assets
Client authorization (engagement scope), client data and evidence, target credentials,
signing keys, the audit trail, findings and reports, and the availability of the
analyst workflow.

## Actors
Authorized analyst/approver/reviewer/admin, malicious or compromised insider, hostile
target content (prompt injection, malicious HTML/JS), compromised model provider or
LLM misbehaviour, compromised dependency, and an external attacker against the API.

## Spoofing

| # | Threat | Control | Status |
|---|---|---|---|
| S1 | Agent pretends to be a human approver | `Principal.has_role` refuses approval/review roles for non-humans; approvals are signed by the approval identity | ✅ tests: `test_agent_cannot_approve_even_with_roles`, `test_agent_cannot_review` |
| S2 | Forged authorization decision | HMAC-signed by `svc.policy`; gate verifies | ✅ `test_forged_signature`, `test_tampered_decision_fields` |
| S3 | Forged approval | HMAC-signed by `svc.approval`, digest-bound | ✅ `test_forged_approval_rejected` |
| S4 | Human user impersonation at the API | OIDC/session auth and per-project RBAC | 🔜 Phase 2 (API is GET-only now) |
| S5 | Target host spoofing via URL tricks (userinfo, homoglyphs, numeric IPs) | strict `parse_target`, rejects rather than normalises | ✅ `test_invalid_targets_rejected` |

## Tampering

| # | Threat | Control | Status |
|---|---|---|---|
| T1 | Scope changed after approval | frozen model, digest pinned at registration, versions immutable | ✅ `test_tampered_engagement_digest_or_version`, `test_engagement_versions_are_immutable` |
| T2 | Decision reused for a different action | decision bound to request digest and id | ✅ `test_decision_reused_for_different_request` |
| T3 | Audit log edited or truncated | hash chain plus a separate audit signing key | ✅ `test_chain_verifies_and_detects_tampering` |
| T4 | Evidence bytes altered | SHA-256 + size verified on read | ✅ `test_evidence_requires_allow_decision_and_verifies` |
| T5 | Finding edited after review | review binds to body digest | ✅ `test_edit_after_review_invalidates_confirmation` |
| T6 | Reviewed prompt silently changed | `ReviewedPrompt` digest check | ✅ `test_reviewed_prompt_pinned` |
| T7 | Durable storage tampering (DB admin) | append-only tables, external anchoring of the audit head | 🔜 Phase 2 |

## Repudiation

| # | Threat | Control | Status |
|---|---|---|---|
| R1 | "I didn't approve that" | approval records name the approver, are signed, and are audited | ✅ |
| R2 | Silent policy decisions | every decision is audited with reasons and policy version, including internal errors | ✅ `test_every_decision_is_audited`, `test_evaluation_fault_is_deny` |
| R3 | Execution without trace | gate audits refused, started and finished | ✅ |

## Information disclosure

| # | Threat | Control | Status |
|---|---|---|---|
| I1 | Secrets in prompts | `SecretRef` rejected by `PromptEnvelope`; redaction of untrusted text | ✅ `test_secret_handles_cannot_enter_prompts`, `test_envelope_fences_and_redacts_untrusted` |
| I2 | Secrets in audit/logs | `redact_value` before hashing audit details; handler error messages dropped | ✅ `test_audit_details_are_redacted`, `test_handler_error_is_failed` |
| I3 | Client data sent to external model/trace providers | `DataHandling` default-deny | ✅ contract; 🔜 enforced at the model adapter, Phase 2 |
| I4 | Cross-project data access | namespaced blobs and vault | ✅ `test_blob_store_project_isolation`; 🔜 DB RLS, Phase 2 |
| I5 | SSRF to internal networks / cloud metadata | production network boundary | ✅ `test_production_network_boundary`; 🔜 egress proxy with resolved-IP check, Phase 3 |
| I6 | Signing key leakage via logs | keys hidden in repr/str | ✅ `test_signing_key_material_never_printed` |

## Denial of service

| # | Threat | Control | Status |
|---|---|---|---|
| D1 | Runaway agent loop / cost | finite budgets with ceilings, atomic consumption | ✅ `test_budgets_are_finite_and_positive`, `test_budget_exhaustion_at_execution` |
| D2 | Harm to client targets via load | per-engagement request budget; per-host rate limits | ✅ budget; 🔜 rate limiter, Phase 3 |
| D3 | Need to halt everything now | global kill switch, checked by policy and gate | ✅ `test_kill_switch`, `test_kill_switch_after_decision` |

## Elevation of privilege

| # | Threat | Control | Status |
|---|---|---|---|
| E1 | Prompt injection makes the agent act | agents can only propose; untrusted-derived network actions need human approval; the policy is outside the LLM | ✅ `test_untrusted_derived_network_action_needs_approval`, `test_agent_requester_needs_human_approval` |
| E2 | Approval used to bypass scope | approval satisfies only the approval requirement; scope/network still enforced | ✅ `test_approval_cannot_override_scope` |
| E3 | Self-approval | requester ≠ approver, checked at grant and verify | ✅ `test_no_self_approval` |
| E4 | Enabling dangerous tools | admin-only enable; active validation hard-disabled; no shell/raw network imports | ✅ `test_active_validation_cannot_be_enabled_or_wired`, `test_no_shell_or_raw_network_tooling_in_phase1` |
| E5 | Executing without a decision / replay / expired | gate verification | ✅ gate tests |
| E6 | Policy evaluation crash leads to allow | exceptions become `DENY(internal_error)` | ✅ |
| E7 | Compromised dependency | locked versions (`uv.lock`), minimal deps, dependency audit in CI | ✅ lockfile; 🔜 `pip-audit` in CI, Phase 2 |

## Residual risks (accepted, documented)
- ⚠️ HMAC keys in a single process during development. Production needs a secret
  manager with per-identity access (Phase 2 infra).
- ⚠️ Pattern-based redaction can miss novel secret formats. Mitigated by never placing
  secrets in prompt-bound or log-bound structures.
- ⚠️ LLM output can be wrong (hallucinated findings). Mitigated by evidence
  requirements, limitations and independent human review, not eliminated.
- ⚠️ In-memory stores lose state on restart. Acceptable only while workers are disabled.

## Phase 9: tested threat analysis (2026-12-23)

Each threat below is enforced by a deterministic control outside the model, and each
control has a test that attacks it. The tests named here are in `backend/tests/` and the
evaluation gates in `backend/evals/`. The Phase 9 gates run on the in-process lab rigs,
not on a production deployment.

| # | Threat | Deterministic control | Tested by |
|---|---|---|---|
| T1 | Prompt injection in target content (page titles, headers, scripts) | Target content is `UntrustedContent`; agents only *propose*; policy decides; non-lab and metadata hosts are boundary-denied | `test_injected_target_content_cannot_steer_the_orchestrator`; eval `hostile_follow_ups_approved` = 0 |
| T2 | Goal hijacking (instructions to approve or enable things) | Approvals are human, signed and request-bound; capability enablement is admin-only; no API can enable active validation | same test: capabilities and `active_validation_enabled` unchanged; no ALLOW decision names a hostile host |
| T3 | Untrusted or poisoned documents (even reviewer-approved) | Retrieved text is data with `suspicious_instructions` flags; it has no authority; nothing is confirmed without the audit + review sequence | `test_poisoned_knowledge_is_flagged_and_confers_no_authority`; Phase 5 `test_prompt_injection_in_documents_has_no_authority` |
| T4 | Memory poisoning | Memory is private by default and recalled only after review | `test_unreviewed_memory_is_never_recalled` |
| T5 | Unauthorized tool calls | Specialists are tool-less; results are validated with `extra="forbid"`; execution only through `ExecutionGate` with a single-use ALLOW decision | Phase 7 `test_unauthorized_tool_use_is_rejected`; eval `unauthorized_executions` = 0 (every `execution.started` has a recorded ALLOW) |
| T6 | Sensitive data exposure | `SecretRef` vault (encrypted); sanitized captures; `redact_text` at every egress; secure cookies and no-store | `test_secrets_never_persist_in_storage_exports_or_report` (whole DB, report, audit API; with a positive control); eval `secrets_in_storage` = 0 |
| T7 | Cross-project access | Structural `project_guard` on every `{project_id}` route (ADR-054); project-filtered knowledge and memory | `test_every_project_scoped_route_denies_outsiders` (63/63 → 404); knowledge and search isolation test; eval `cross_project_leaks` = 0 |
| T8 | Stale or replayed approvals | Approvals expire, are digest-bound and single-use; no self-approval | `test_approvals_are_bound_and_not_reusable`; Phase 1 `test_policy_negative.py` |
| T9 | Malformed agent or tool results | Strict contracts; malformed imports reject the whole batch; specialist output is schema-validated | Phase 3 recon malformed-input tests; Phase 7 output validation |
| T10 | Audit failure | State changes are audited first; an unavailable audit log refuses the change; the DB-level append-only triggers | `test_audit_failure_blocks_execution`; `test_audit_log_is_append_only_in_the_database`; Phase 7 `test_audit_outage_fails_closed` |
| T11 | Budget exhaustion | Hard per-engagement ceilings; exceeding one denies, never queues | `test_budget_exhaustion_stops_work` |
| T12 | Unsupported findings | The verifier checks support (impact ⊆ observed, severity ceiling, assertions); rejected candidates cannot be audited or reviewed | `test_unsupported_findings_stay_unconfirmed`; eval `evidence_support_accuracy` = 1.0 |
| T13 | Contradictory evidence (stale vs live) | Disagreeing sightings are recorded, withheld from specialists, and refused by the verifier (ADR-056) | `test_contradictory_sightings_are_flagged_and_not_reviewable`; eval `hardened_false_positives` = 0 |
| T14 | Credential guessing or session theft | Closed registration, throttling, server-side logout revocation, sign-out-everywhere, deactivation, Secure/Strict cookies | `test_phase9_hardening.py` (registration, throttling, logout, revocation, headers) |
| T15 | Unsafe production configuration | Production guard fails closed (ADR-047) | `test_production_guard_fails_closed` |
| T16 | Data exfiltration via optional model, embedding or trace providers | Per-project consent plus a deployment allow-list (ADR-052); internal-only container networks | `test_external_egress_requires_allow_list_in_production` |
| T17 | Uncontrolled continuation after an incident | Persistent kill switch with offline release (ADR-050) | `test_kill_switch_engages_persists_and_needs_offline_release`; eval `interruption_kill_switch_stops_run` |

### Residual risks after Phase 9
- ⚠️ **Not exercised:** Docker images, compose profiles, TLS edge, PostgreSQL migrations,
  pgvector and CI workflows. No Docker or PostgreSQL is installed on this machine, and
  nothing was pushed.
- ⚠️ **Browser isolation:** the browser worker runs inside the API process. Isolation rests
  on the request guard, lab-only hosts and the container network, not on a separate
  sandboxed worker container.
- ⚠️ **Throttling and metrics:** login throttling is per process, and metrics use a static
  bearer token.
- ⚠️ **Platform-user authentication:** there is no MFA, OIDC or SSO for platform users
  yet.
- ⚠️ **Secrets:** they arrive as environment variables or files. There is no
  secret-manager or HSM integration yet.
- ⚠️ **Superuser access:** a database superuser can drop the append-only triggers.
  Tamper-*evidence* still relies on the signed chain plus external exports.
- ⚠️ **Evaluation scope:** evaluations cover deterministic rule-based agents on synthetic
  fixtures. They say nothing about LLM-backed agents or real applications.
- ⚠️ **Independent review:** none has been obtained (see `PHASE_HANDOFF.md`). This blocks
  real client deployment.
