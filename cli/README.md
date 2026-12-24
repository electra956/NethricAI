# nethric-ai

`nethric-ai` installs, operates and upgrades a **private** deployment of Nethric AI, a
policy-governed platform for *authorized* web, API and AI application security
assessments.

The CLI manages versioned Docker Compose deployments of prebuilt containers. It never
installs operating-system packages. It starts services only when you ask, downloads
images only with your consent, and never shares diagnostics.

```bash
pipx install nethric-ai
nethric-ai doctor      # check prerequisites (read-only)
nethric-ai setup       # first-run wizard: admin, networking, models, embeddings, governance
nethric-ai start       # downloads images only after you consent
nethric-ai status
```

## Requirements

- **Supported and tested:** Linux x86_64 with Docker Engine 24+ and the Compose v2 plugin,
  tested on Ubuntu 24.04 (WSL2).
- **Other platforms** are untested. See the platform table in the installation guide.
- **Resources:** about 4 GB RAM and 10 GB of disk for images and data.
- **Python:** 3.10+ for the CLI itself.
- **Models:** model provider credentials only if you choose an external provider. The
  platform also runs without any LLM.

## Commands

`doctor` · `setup` · `start` · `stop` · `restart` · `status` · `logs` · `update` ·
`backup` · `restore` · `support-bundle` · `config` · `uninstall` · `version`

Full reference: `docs/cli-reference.md` in the project repository.

## Security notes

- **Private by default:**
  - The dashboard listens on `127.0.0.1` behind TLS (self-signed unless you provide a
    certificate).
  - The API containers have no internet route.
  - External model or embedding providers need an explicit host allow-list *and*
    per-project consent.
- **Secrets** are generated locally under `~/.nethric-ai/secrets` (0600) and never
  printed.
- **Backups** contain the database only: keep your secrets in a secret manager.
- **Reporting vulnerabilities:** see `SECURITY.md` in the repository.

License: Apache-2.0.
