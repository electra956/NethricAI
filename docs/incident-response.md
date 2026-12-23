# Incident response runbook

Fill in before deployment:

| Role | Name | Contact |
|---|---|---|
| Incident commander | _tbd_ | _tbd_ |
| Platform operator (holds the keys) | _tbd_ | _tbd_ |
| Client liaison / legal | _tbd_ | _tbd_ |

## Severity

| Level | Examples | Response |
|---|---|---|
| SEV-1 | Possible action against an unapproved target; suspected cross-project data exposure; key or credential compromise; audit chain verification failure | Engage the kill switch immediately; page the commander |
| SEV-2 | An agent or orchestrator behaving outside its plan; repeated policy denials suggesting manipulation; authentication attack | Cancel the engagement; investigate within 1 hour |
| SEV-3 | Degraded service; failed backup; dependency advisory | Ticket; fix within an agreed SLA |

## 1. Contain (minutes)

1. **Stop all execution.** Use Settings → Emergency stop, or:
   ```bash
   curl -X POST https://<host>/api/v1/admin/kill-switch -H "Authorization: Bearer <admin token>" \
     -H "Content-Type: application/json" -d '{"reason":"SEV-1 <ticket>"}'
   ```
   The kill switch persists across restarts (ADR-050). The API cannot release it.
2. **Cancel affected engagements** (engagement approver: set the status to cancelled).
3. **Cut sessions.** For each suspect account, use Settings → *Sign out everywhere* or
   *Deactivate*.
4. **Suspected key compromise:** stop the stack (`docker compose ... stop backend edge`).
   Do **not** delete data.

## 2. Preserve evidence

- **Audit export (signed chain with head hash):**
  ```bash
  uv run python scripts/ops.py audit-export --dest ir/<ticket>/audit.jsonl
  ```
  Record the reported `head_hash` in the ticket.
- **Database:** back it up (`pg_dump`, see `docs/deployment.md`) and verify it with
  `ops.py verify`.
- **Logs:** copy container logs and edge access logs.
- **Integrity:** compute SHA-256 of every artefact. SHA-256 proves byte integrity only,
  not what happened.

## 3. Investigate

- **Audit trail** (Audit view or export), in particular:
  - `policy.decision` with `allow` for the engagement;
  - `execution.started` and `execution.finished`;
  - `approval.granted`;
  - `capability.enabled`;
  - `auth.event` (`login_failed`, `login_throttled`, `roles_changed`, `user_created`,
    `sessions_revoked`);
  - `kill_switch`;
  - `evidence.purged`.
- **Chain integrity:** `ops.py verify` reports `audit_chain_ok`. A failure means tampering
  or the wrong key: treat it as SEV-1.
- **Agent behaviour:** check orchestrator runs (Agent Control Center) for adaptations and
  follow-ups. Agents cannot authorize actions; any executed action has a human approval
  and an ALLOW decision in the chain.

## 4. Eradicate and recover

- **Rotate keys** when compromised:
  - A new `SECASSESS_AUTH_KEY` invalidates every session.
  - A new `SECASSESS_POLICY_KEY` and `SECASSESS_APPROVAL_KEY` invalidate outstanding
    decisions and approvals.
  - Changing `SECASSESS_AUDIT_KEY` makes earlier events unverifiable with the new key.
    Keep the old key escrowed for verification and record the rotation as an ADR.
  - `SECASSESS_MASTER_KEY` rotation requires re-encrypting the vault: plan it as a
    maintenance task.
- **Reset credentials** for affected users. The admin creates new accounts; old ones stay
  deactivated for the record.
- **Patch** the root cause, then add a regression test and, if relevant, an evaluation
  fixture.
- **Release the kill switch** only after the commander's approval, with the service
  stopped:
  ```bash
  docker compose ... stop backend
  uv run python scripts/ops.py kill-switch-release --operator <name> --reason "<ticket>: resolved"
  docker compose ... start backend
  ```

## 5. Notify and learn

- Notify affected clients per contract and applicable law. Use facts from the audit
  trail, not assumptions.
- Within 5 working days, write a post-incident review: timeline, root cause, what the
  controls did, gaps, and actions (tests, ADRs).
