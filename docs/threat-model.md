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
