# Deployment guide: private deployment (release candidate)

**Status:** release candidate, *not* production-ready.

- The container profiles and CI workflows below were written and reviewed, but have
  **not** been built or run on the development machine, which has no Docker or PostgreSQL.
- An independent security review is required before any real client deployment (see
  `PHASE_HANDOFF.md`).
- Run every step in a staging environment first.

## 1. What you deploy

| Service | Image | Network | Notes |
|---|---|---|---|
| `postgres` | `pgvector/pgvector:0.8.0-pg16` | `data` (internal) | password from `deploy/secrets/postgres_password` |
| `migrate` | `nethric-backend` | `data` | one-shot `alembic upgrade head` |
| `backend` | `nethric-backend` | `data`, `app` (both internal) | no published port, no internet route |
| `edge` | `nethric-edge` | `app`, `public` | TLS on 443, redirect on 80, dashboard + API proxy |
| `egress-proxy` *(profile `egress`)* | squid | `app`, `public` | only for allow-listed model providers |
| `prometheus` *(profile `monitoring`)* | Prometheus | `app` | scrapes `/metrics` with a bearer token |

Assessment targets are never reached from this deployment. Production engagements
perform no network actions; the analyst-led browser and lab validation are lab-only.

## 2. Prerequisites

- **Host:** a Linux host with Docker Engine 24+ and Compose v2; at least 4 vCPU and 8 GB
  RAM.
- **TLS:** a certificate and key for the dashboard hostname, from your PKI. Mount them
  read-only at `TLS_DIR` as `fullchain.pem` and `privkey.pem`.
- **Secrets:** a secret manager for keys and passwords. Never commit them; `.gitignore`
  excludes `deploy/.env.production` and `deploy/secrets/`.
- **Images:** images built by CI (`ci.yml` → `containers`) with Trivy passing, or built
  locally from a tagged commit.

## 3. Configure

1. Copy `deploy/.env.production.example` to `deploy/.env.production` and fill every value:
   - five distinct 32-byte hex keys: `python -c "import secrets; print(secrets.token_hex(32))"`;
   - `DATABASE_URL` with the real password;
   - `SECASSESS_CORS_ORIGINS` set to your HTTPS origin;
   - `SECASSESS_METRICS_TOKEN` if you enable monitoring.
2. Create `deploy/secrets/postgres_password` and `deploy/secrets/metrics_token` with mode
   0400.
3. Validate the configuration. It must print `"problems": []`:
   ```bash
   docker run --rm --env-file deploy/.env.production nethric-backend:$VERSION \
     python scripts/ops.py check-config     # or locally: uv run python scripts/ops.py check-config
   ```
   The API refuses to start in `SECASSESS_ENV=production` while any problem remains
   (ADR-047).
4. External model providers stay off by default. To allow one:
   - list its host in `SECASSESS_ALLOWED_EGRESS_HOSTS` **and** in
     `deploy/egress/squid.conf`;
   - set `SECASSESS_EGRESS_PROXY_URL=http://egress-proxy:3128`;
   - start with `--profile egress`;
   - each project must still opt in (`external_processing_allowed`).

## 4. First start

```bash
cd deploy
docker compose -f compose.prod.yml --env-file .env.production up -d postgres
docker compose -f compose.prod.yml --env-file .env.production run --rm migrate
docker compose -f compose.prod.yml --env-file .env.production up -d backend edge
```

- **Health:** the edge's `https://<host>/health/ready` must return `"status":"ready"`,
  `database: ok` and `audit_chain: ok`. The container health checks use the same endpoint.
- **Bootstrap admin:**
  - With `SECASSESS_BOOTSTRAP_ADMIN_*` set, the admin is created on first start; otherwise
    register the first account in the dashboard.
  - Then remove the bootstrap password from the environment.
  - Registration is closed afterwards: admins create accounts under Settings → People &
    roles.
- **Capabilities:** each one is enabled explicitly by an admin (Settings → Capabilities).
  Leave workers disabled unless a reviewed workflow needs them. If enabled, set
  `SECASSESS_WORKERS_ACKNOWLEDGED=true` deliberately.

## 5. Monitoring

- **Enable:** `docker compose ... --profile monitoring up -d prometheus`. Alert rules are
  in `deploy/monitoring/alerts.yml`:
  - API down;
  - kill switch engaged;
  - sustained 5xx;
  - elevated authentication failures.
- **Logs:** JSON-file driver with rotation (20 MB × 5). Ship them to your SIEM. Audit
  events stay in the database, and are exported with `ops.py audit-export`.
- **Daily checks:**
  - `/health/ready`;
  - `ops.py verify` on the latest backup;
  - review of `auth.event` failures.

## 6. Backups

- **PostgreSQL (production):**
  ```bash
  docker compose -f compose.prod.yml exec -T postgres \
    pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc > backups/nethric-$(date -u +%Y%m%dT%H%MZ).dump
  ```
  Store backups encrypted and off-host. Keep the five keys in the secret manager: a
  backup is useless without `SECASSESS_AUDIT_KEY` (verification) and
  `SECASSESS_MASTER_KEY` (vault and knowledge blobs).
- **SQLite (single-user or evaluation only):**
  `uv run python scripts/ops.py backup --dest backups/db-<date>.sqlite`. This is an online,
  consistent copy with an integrity check.
- **Verify every backup** after restoring it into a scratch database:
  ```bash
  DATABASE_URL=postgresql+psycopg://...scratch... SECASSESS_AUDIT_KEY=... \
    uv run python scripts/ops.py verify
  ```
  `audit_chain_ok` must be `true`. The command also reports the schema revision and row
  counts.

## 7. Evidence retention

```bash
uv run python scripts/ops.py retention --days 365            # dry run: what would go
uv run python scripts/ops.py retention --days 365 --apply --operator alice
```

- Retention deletes evidence *bytes* only.
- Metadata, SHA-256 and the audit trail remain, and the purge itself is audited.
- After a purge, integrity checks report those items as missing, never as verified.
- Agree the retention period with each client before you set it.

## 8. Upgrades

Before upgrading, read `docs/rollback.md`. Then:

1. Back up and verify the backup.
2. Pull the images for the new tag.
3. Run `migrate`.
4. Restart `backend` and `edge`.
5. Check health.

## 9. Pre-production checklist

- [ ] An independent security review was completed and its findings were resolved.
- [ ] CI is green on the release tag: tests, PostgreSQL migrations, eval gates, SAST, SCA,
      secrets, Trivy, SBOM and license policy.
- [ ] `ops.py check-config` reports no problems.
- [ ] TLS certificate from your PKI; HSTS is acceptable for the hostname.
- [ ] Backups are scheduled, and a restore + `ops.py verify` has been rehearsed.
- [ ] The incident-response contacts in `docs/incident-response.md` are filled in.
- [ ] External processing is off, or allow-listed per contract.
