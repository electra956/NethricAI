# Release notes: Nethric AI 0.10.0rc1 (release candidate)

**Status:** release candidate, **not published**. Publication to GitHub Releases, GHCR and
PyPI is a separate, owner-approved action (see `docs/owner-approval-checklist.md`).

| Artifact | Version |
|---|---|
| CLI (`nethric-ai`, PyPI name) | 0.10.0rc1 |
| Images (`ghcr.io/electra956/nethric-backend`, `nethric-edge`, `nethric-demo`) | 0.10.0 |
| Database schema | `0008_phase9_hardening` |
| License | Apache-2.0 |

## New in 0.10

- **`nethric-ai` CLI:** a Typer entry point with `doctor`, `setup`, `start`, `stop`,
  `restart`, `status`, `logs`, `update`, `backup`, `restore`, `support-bundle`, `config`,
  `uninstall` and `version`.
  - **Consent first:** image downloads, upgrades and destructive actions ask first (the
    default answer is *no*). Without a terminal, the CLI refuses unless `--yes` is given.
  - **No silent actions:** it never installs OS packages, starts services on its own,
    shares diagnostics, or deletes data unasked.
- **First-run wizard:** administrator, private networking (loopback by default, TLS),
  model providers (none by default), embeddings (local by default), governance,
  knowledge and optional services.
- **Versioned compose profiles:**
  - core services (PostgreSQL, one-shot migrations, API, TLS edge);
  - optional `egress` proxy and `monitoring` (Prometheus) profiles;
  - a separate, isolated `nethric-demo` project with a simulated target.
- **Upgrades and recovery:**
  - `update` takes a backup first, then migrates and checks readiness;
  - `update --rollback` restores the pre-upgrade database and version;
  - `backup` and `restore` use `pg_dump` with SHA-256 manifests, tamper detection and
    audit-chain verification.
- **Support:** `support-bundle` writes a local, redacted archive and uploads nothing.
- **Images:** OCI labels; a non-root data directory for checkpoints; a demo image with
  headless Chromium.
- **Release engineering:**
  - wheel and sdist;
  - CycloneDX SBOMs and SHA-256 checksums;
  - cosign keyless signatures and SLSA build provenance, configured in CI;
  - a *draft* GitHub Release and PyPI trusted publishing behind separate approvals.
- **Documentation:**
  - installation guide with a precise platform table;
  - generated CLI reference, tested against the code;
  - website source;
  - accessibility and localization readiness;
  - support and responsible-disclosure policies;
  - release-readiness report.

Platform changes since 0.9 (Phase 9 work) are listed in `CHANGELOG.md`.

## Known limitations

- **Platform coverage:** only Linux x86_64 is tested (see `docs/install.md` §Platform
  support). No arm64 images are built.
- **Signing and attestations:** they run only in the release workflow, which has not
  executed yet. Local artifacts are checksummed but unsigned.
- **No independent security review** of the platform has been obtained.
- **Isolated demo:** the demo image (`nethric-demo`) was **not built or tested** for this
  candidate, so `start --demo` is unverified.
- **Optional profiles:** the `egress` and `monitoring` profiles were validated as
  configuration only, never started.
- **Agents:** they are rule-based; no LLM-backed agent is shipped.
- **Login throttling** is per process.
- **No MFA or SSO** for platform users.
- **Upgrades:** the compatible-upgrade path is verified from 0.8.0 (schema 0007, built
  from source) to 0.10.0, with rollback (`docs/release-readiness.md` §2). No earlier
  version was ever released.

## Upgrade

```bash
pipx upgrade nethric-ai
nethric-ai update          # backup -> download (with consent) -> migrate -> restart
nethric-ai update --rollback   # if needed: restores the pre-upgrade backup
```
