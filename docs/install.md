# Installing Nethric AI

`nethric-ai` is a command-line tool that installs and operates a **private** Nethric AI
deployment: versioned Docker Compose profiles running prebuilt, non-root containers.

What it does **not** do:
- install operating-system packages;
- start anything you didn't ask for;
- download images without your consent;
- send diagnostics anywhere.

> **Release status:** 0.10.0rc1 is a release candidate. It has not been published to PyPI
> or GHCR yet. Until the owner approves publication, install from a local wheel built
> from source (see [Install from source](#install-from-source)).

## Platform support

| Platform | Status | Evidence |
|---|---|---|
| Linux x86_64, Ubuntu 24.04 under WSL2, Docker Engine from Ubuntu packages | **Tested**: full lifecycle | `docs/release-readiness.md` §Lifecycle |
| Linux x86_64, Ubuntu 22.04 / 24.04, native | CI-configured (`ci.yml` → `e2e`), **not yet executed** | — |
| CLI only (doctor, setup, config) on Windows 11 x86_64, Python 3.12 | **Tested**: install, doctor (missing Docker), setup | `docs/release-readiness.md` |
| Windows or macOS with Docker Desktop | **Untested.** The CLI warns ("not tested by this release") | — |
| Linux arm64 (aarch64) | **Untested.** No arm64 images are built | — |
| Python 3.10, 3.11, 3.13 for the CLI | CI matrix configured, **not yet executed**; tested locally on 3.12 only | — |
| Rootless Docker, Podman | **Untested** | — |

## Prerequisites

| Requirement | Minimum | Check |
|---|---|---|
| Docker Engine | 24 | `docker version` |
| Docker Compose plugin | v2.17 | `docker compose version` |
| Python (for the CLI) | 3.10 | `python3 --version` |
| Memory / disk | 4 GB / 10 GB free | `nethric-ai doctor` |
| Free ports on the bind address | 8443 and 8080 (configurable) | `nethric-ai doctor` |

Install Docker yourself, following Docker's or your distribution's documentation; the
CLI only tells you what is missing. Run the CLI as a regular user who may use Docker
(member of the `docker` group, or rootless Docker). Membership of the `docker` group is
root-equivalent on that host: grant it deliberately.

## Install

```bash
pipx install nethric-ai          # after publication; until then use a local wheel (below)
nethric-ai doctor
```

### Install from source

```bash
git clone https://github.com/electra956/NethricAI.git && cd NethricAI/cli
uv build                          # or: python3 -m pip wheel . -w dist
pipx install dist/nethric_ai-*.whl
```

Before publication, the images must also be built locally (see `deploy/e2e/build-images.sh`).

## First-run setup

```bash
nethric-ai setup
```

The wizard asks, in order:

1. **Administrator:** e-mail and initial password (12+ characters). The password is
   removed from disk after the first successful start.
2. **Private networking:**
   - bind address (default `127.0.0.1`, loopback only), hostname and ports;
   - TLS: a locally generated self-signed certificate, or your own (`provided`).
3. **Model providers:**
   - default `none` (the platform works without an LLM);
   - for an external provider, give an explicit host allow-list. Each project must also
     consent, and API keys are entered per project in the dashboard.
4. **Embeddings:** default `local`, where no data leaves the host.
5. **Governance:** workers (default off), session lifetime, sign-in throttling, retention
   target and metrics.
6. **Knowledge:** default collection visibility and upload size.
7. **Optional services:** the egress proxy (enabled automatically for an external
   provider) and Prometheus monitoring.

Non-interactive (automation):

```bash
NETHRIC_ADMIN_PASSWORD='…' nethric-ai setup --non-interactive --admin-email admin@example.org \
  --answers answers.json        # optional partial config, e.g. {"network": {"https_port": 9443}}
```

Setup writes only into `~/.nethric-ai` (override with `NETHRIC_HOME`):

| Path | Content |
|---|---|
| `config.json` | your choices (no secrets) |
| `secrets/` | generated keys and passwords (0700/0600); back these up in a secret manager |
| `tls/` | certificate and key |
| `compose/` | rendered compose files and environment |
| `backups/`, `support-bundles/` | created on demand |

## Start and check

```bash
nethric-ai start        # asks before downloading images
nethric-ai status
```

Open `https://localhost:8443`. The browser will warn about the self-signed certificate.
Sign in with the administrator account. Registration is closed: create other users under
**Settings → People & roles**.

## Day-to-day

| Task | Command |
|---|---|
| Stop or start | `nethric-ai stop` / `nethric-ai start` |
| Restart after a config change | `nethric-ai config set network.https_port 9443` then `nethric-ai restart` |
| Logs | `nethric-ai logs backend --tail 200` |
| Back up | `nethric-ai backup` (database only, with a SHA-256 manifest) |
| Restore | `nethric-ai restore ~/.nethric-ai/backups/<file>.dump` (asks you to type `restore`) |
| Upgrade | `pipx upgrade nethric-ai` then `nethric-ai update` (backs up, migrates, restarts) |
| Undo the last upgrade | `nethric-ai update --rollback` (restores the pre-upgrade backup) |
| Diagnostics for support | `nethric-ai support-bundle` (local zip, redacted; review before sharing) |
| Isolated demo | `nethric-ai start --demo` (separate project with a simulated target; **not yet tested** in 0.10.0rc1) |
| Remove | `nethric-ai uninstall` (keeps data), or with `--purge-data` (asks you to type a confirmation) |

The full command reference is in `docs/cli-reference.md`.

## Configuration keys

Change keys with `nethric-ai config set <key> <value>`, then run `nethric-ai restart`.

| Key | Default | Notes |
|---|---|---|
| `network.bind_address` | `127.0.0.1` | `0.0.0.0` exposes the dashboard to your network |
| `network.https_port` / `network.http_port` | `8443` / `8080` | |
| `network.hostname` | `localhost` | |
| `network.tls` | `self-signed` | `provided` needs `cert_path` and `key_path` |
| `models.provider` | `none` | `openai_compatible`, `anthropic` |
| `models.allowed_egress_hosts` | `[]` | comma-separated |
| `embeddings.provider` | `local` | `openai_compatible` |
| `governance.workers_enabled` | `false` | |
| `governance.session_hours` | `8` | |
| `governance.login_max_failures` | `5` | |
| `governance.retention_days` | `365` | target only; apply with `ops.py retention` (see `docs/deployment.md`) |
| `governance.metrics` | `false` | token-protected `/metrics` |
| `optional_services.egress` / `.monitoring` | `false` | |

`version` cannot be changed with `config set`: use `nethric-ai update`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `doctor`: docker CLI not found / daemon not reachable | Install or start Docker; add your user to the `docker` group and sign in again |
| `start`: port already in use | `nethric-ai config set network.https_port <free port>` |
| `start`: consent not given | You ran it without a terminal: add `--yes` to consent to image downloads |
| Not ready in time | `nethric-ai logs backend`. A database or key problem shows there. The API refuses to start with unsafe configuration and lists why |
| Restore says checksum mismatch | The backup file changed after it was made. Use another backup |

## Uninstall

```bash
nethric-ai uninstall                       # containers removed; data, config, backups kept
nethric-ai uninstall --purge-data          # also database volumes, config, secrets
nethric-ai uninstall --purge-data --purge-backups --remove-images
pipx uninstall nethric-ai
```
