# nethric-ai CLI reference

Generated from nethric-ai 0.10.0rc1 by `python -m nethric_ai.docgen`. Do not edit by hand.

Exit codes: `0` success · `1` operation failed · `2` prerequisite or configuration problem · `3` consent not given (no change was made).

Environment: `NETHRIC_HOME` (default `~/.nethric-ai`), `NETHRIC_ADMIN_PASSWORD` (setup only), `NETHRIC_DOCKER` (path to the docker CLI).

## Commands

### `nethric-ai backup`

Back up the database (pg_dump + manifest with SHA-256). Secrets are not included.

| Option / argument | Description | |
|---|---|---|
| `--output` | Directory for the backup. | |

### `nethric-ai config get`

Print one value, e.g. `network.https_port`.

| Option / argument | Description | |
|---|---|---|
| `KEY` | argument | required |

### `nethric-ai config path`

Print where configuration, secrets and backups are stored.

### `nethric-ai config set`

Change one value (validated, re-rendered; restart to apply).

| Option / argument | Description | |
|---|---|---|
| `KEY` | argument | required |
| `VALUE` | argument | required |

### `nethric-ai config show`

Print the configuration (it contains no secrets).

### `nethric-ai config validate`

Validate the configuration.

### `nethric-ai doctor`

Check prerequisites and configuration (read-only; installs nothing).

| Option / argument | Description | |
|---|---|---|
| `--json` | Machine-readable output. | |

### `nethric-ai logs`

Show service logs (local only; nothing is sent anywhere).

| Option / argument | Description | |
|---|---|---|
| `SERVICE` | argument | optional |
| `--tail` |  (default `200`) | |
| `--follow`, `-f` |  | |
| `--demo` | Act on the isolated local demo project instead. | |

### `nethric-ai restart`

Restart running services.

| Option / argument | Description | |
|---|---|---|
| `--demo` | Act on the isolated local demo project instead. | |
| `--timeout` |  (default `300`) | |

### `nethric-ai restore`

Replace the database with a backup (destructive; asks for confirmation).

| Option / argument | Description | |
|---|---|---|
| `BACKUP_FILE` | argument | required |
| `--yes`, `-y` | Consent to downloads/changes without prompting. | |
| `--timeout` |  (default `600`) | |

### `nethric-ai setup`

First-run administrator wizard. Writes local config, secrets and TLS; starts nothing.

| Option / argument | Description | |
|---|---|---|
| `--non-interactive` | Use defaults/answers; never prompt. | |
| `--answers` | JSON file with config answers. | |
| `--admin-email` | Administrator e-mail. | |
| `--admin-password-file` | File containing the initial administrator password (12+ chars). Alternatively set NETHRIC_ADMIN_PASSWORD. | |
| `--reconfigure`, `--no-reconfigure` | Change settings of an existing setup (secrets are kept). | |
| `--yes`, `-y` | Consent to downloads/changes without prompting. | |

### `nethric-ai start`

Start the deployment (downloads images only with consent).

| Option / argument | Description | |
|---|---|---|
| `--yes`, `-y` | Consent to downloads/changes without prompting. | |
| `--demo` | Act on the isolated local demo project instead. | |
| `--timeout` | Seconds to wait for readiness. (default `300`) | |

### `nethric-ai status`

Show container state, readiness and versions.

| Option / argument | Description | |
|---|---|---|
| `--demo` | Act on the isolated local demo project instead. | |
| `--json` |  | |

### `nethric-ai stop`

Stop containers. Data, configuration and backups are kept.

| Option / argument | Description | |
|---|---|---|
| `--demo` | Act on the isolated local demo project instead. | |

### `nethric-ai support-bundle`

Write a local, redacted diagnostics archive. Nothing is uploaded or shared.

| Option / argument | Description | |
|---|---|---|
| `--include-logs`, `--no-include-logs` | Include the last 500 log lines per service (redacted). | |
| `--output` | Zip file to write. | |

### `nethric-ai uninstall`

Remove containers. Data, configuration and backups are kept unless purged.

| Option / argument | Description | |
|---|---|---|
| `--purge-data`, `--no-purge-data` | Also delete database volumes, configuration and secrets. | |
| `--purge-backups`, `--no-purge-backups` | Also delete backups. | |
| `--remove-images`, `--no-remove-images` | Also delete downloaded images. | |
| `--yes`, `-y` | Consent to downloads/changes without prompting. | |
| `--demo` | Act on the isolated local demo project instead. | |

### `nethric-ai update`

Upgrade (backup, download, migrate, restart) or roll back the last upgrade.

| Option / argument | Description | |
|---|---|---|
| `--to` | Target product version (default: this CLI's). (default `0.10.0`) | |
| `--rollback`, `--no-rollback` | Return to the version and database state before the last update. | |
| `--yes`, `-y` | Consent to downloads/changes without prompting. | |
| `--timeout` |  (default `600`) | |

### `nethric-ai version`

Print CLI and default product versions.
