# Rollback and recovery guide

## Principles

- **Back up first.** Before every upgrade, take a backup and verify it with
  `ops.py verify`.
- **Migrations are versioned.** Each one has a tested `downgrade()` on SQLite. On
  PostgreSQL they are tested in CI (not yet run). The current head is
  `0008_phase9_hardening`.
- **The audit log is append-only.**
  - Never "roll back" audit rows. Migration 0008's downgrade only removes the triggers; it
    deletes no audit data.
  - Restoring a database backup *does* discard later audit events. Export the audit chain
    first (`ops.py audit-export`) so that history is kept outside the database.

## A. Application-only rollback (no schema change between versions)

```bash
VERSION=<previous> docker compose -f deploy/compose.prod.yml --env-file deploy/.env.production up -d backend edge
```

Check `/health/ready`.

## B. Rollback across a schema migration

1. **Stop and export.** Stop the `backend`, then export the audit chain:
   `ops.py audit-export --dest rollback/<date>/audit.jsonl`.
2. **Downgrade with the newer image** (it contains the downgrade code):
   ```bash
   docker compose ... run --rm migrate alembic downgrade <target_revision>
   ```
   Revisions:

   | Revision | Phase |
   |---|---|
   | `0007_phase8_reports` | Phase 8 |
   | `0006_phase7_findings` | Phase 7 |
   | `0005_phase6_orchestrator` | Phase 6 |
3. **Start the previous image** (`VERSION=<previous>`) and check health.
4. **Verify the database** with `ops.py verify`.

The downgrades are destructive for the tables they drop: 0008 drops `revoked_tokens`, so
revoked tokens become valid again until they expire. **After rolling back past 0008,
rotate `SECASSESS_AUTH_KEY`** to invalidate every session.

## C. Restore from backup (data loss or corruption)

1. Stop `backend` and `edge`.
2. Restore:
   - PostgreSQL: `pg_restore --clean --if-exists -d <db> nethric-<stamp>.dump`;
   - SQLite: copy the verified backup file in place.
3. Run `ops.py verify` against the restored database. `audit_chain_ok` must be `true`
   with the **same** `SECASSESS_AUDIT_KEY` as at backup time.
4. Start the services. A kill switch that was engaged at backup time stays engaged
   (ADR-050).
5. Record the restore window in the incident ticket. Events after the backup exist only
   in exports and logs.

## D. Tested on the development workstation (SQLite)

| Check | Result |
|---|---|
| `alembic upgrade head` → `downgrade -1` → `upgrade head` (0008) | passed |
| Online backup → verify chain with the right key → verify with a wrong key | chain OK / chain fails (`test_backup_restore_verifies_chain_and_detects_tampering`) |
| Audit export with head hash | passed |
| Kill switch survives restart; offline release | passed |

PostgreSQL restore and image rollback have **not** been rehearsed. Rehearse both in
staging before production.
