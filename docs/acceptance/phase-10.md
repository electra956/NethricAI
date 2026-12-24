# Phase 10 acceptance evidence

**Status:**
- **Passed for a release candidate (2026-12-24).** A clean install and a compatible
  upgrade are verified, the documents match the supported commands, the artifacts are
  checked, and the mandatory security tests pass.
- **Not published.** Public release is a separate approved action.
- **Signing and provenance** are configured, not executed.

**Acceptance statement:** *A clean install and compatible upgrade are verified; documents
match supported commands; verified artifacts and mandatory security tests pass. Public
release is a separate approved action.*

Full report: `docs/release-readiness.md`. Lifecycle evidence:
`docs/release-evidence/e2e-lifecycle-0.10.0rc1.txt`.

## Commands (real output)

| Command | Result |
|---|---|
| `deploy/e2e/build-images.sh 0.10.0 0.8.0 483110b` (WSL2 Ubuntu 24.04, Docker 29.1.3) | 4 images built |
| `deploy/e2e/lifecycle.sh <wheel> 0.8.0 0.10.0` | **41 passed, 0 failed** |
| `nethric-ai setup` / `start` / `status` (persistent deployment) | ready at `https://localhost:8443`; reachable from Windows; HTTP redirect keeps the port |
| `uv build` + `twine check` (CLI) | wheel and sdist PASSED |
| CLI `pytest` / `ruff` / `mypy --strict` | 32 passed, 1 skipped / clean / clean (13 files) |
| Backend `pytest` / `mypy` / `ruff` | 319 passed / clean (124 files) / clean |
| `python -m evals.run` | 17/17 mandatory gates pass |
| `pip-audit --strict` (CLI deps) · license policy | no known vulnerabilities · OK |
| `docker compose config -q` (CLI core and demo compose, `deploy/compose.prod.yml`, all profiles) | valid |

## Criteria → evidence

| # | Criterion (prompt) | Evidence |
|---|---|---|
| P1 | Python CLI with `pyproject.toml` and a Typer entry point for `nethric-ai` | `cli/pyproject.toml`, `nethric_ai.cli:main` |
| P2 | doctor, setup, start, stop, status, logs, restart, update, backup, restore, support-bundle, config, uninstall | `docs/cli-reference.md` (generated); CLI tests; lifecycle |
| P3 | Versioned compose profiles, prebuilt containers, optional services and isolated demo kept separate | `assets/compose.yml` (core + `egress`/`monitoring` profiles), `assets/demo.compose.yml` (separate project). **The demo image is untested** |
| P4 | Private, non-root deployments by default | loopback bind; same-origin; internal networks; users 10001/101; read-only; `cap_drop: ALL` |
| P5 | No silent OS installs, service starts, diagnostic sharing or data deletion | consent module; tests; lifecycle (exit 3 without consent; uninstall keeps volumes) |
| P6 | Consent for downloads, upgrades and destructive operations | `consent.py`; lifecycle steps for start, update, restore and purge |
| P7 | First-run admin wizard: models, embeddings, secrets, private networking, governance, knowledge | `nethric-ai setup` (7 steps); non-interactive path tested |
| P8 | Wheel and sdist, tested images, GitHub Releases, GHCR and PyPI configs | `cli/dist`; images built and tested locally; `release.yml` (draft release, GHCR, PyPI trusted publishing) |
| P9 | Name availability, licenses, checksums, SBOM, provenance, signed artifacts | PyPI name checked; Apache-2.0; `SHA256SUMS`; CycloneDX. **Provenance and signing are CI-only and not run** |
| P10 | Separate owner approval before publication | environments `release` and `pypi`; `docs/owner-approval-checklist.md` |
| P11 | Test fresh install, missing prerequisites, port conflicts, restart, upgrade, rollback and backup recovery | lifecycle 41/41; Windows and pre-Docker Ubuntu `doctor` |
| P12 | Document untested platforms precisely | `docs/install.md` §Platform support; report §6 |
| P13 | Website and docs source, install guide, CLI reference, accessibility, localization, release notes, support, disclosure | `site/mkdocs.yml` (strict build), `docs/install.md`, `docs/cli-reference.md`, `docs/accessibility.md`, `docs/localization.md`, `docs/release-notes.md`, `SUPPORT.md`, `SECURITY.md` |
| P14 | No invented compliance or performance claims | explicit non-claims in `docs/index.md`, `docs/accessibility.md` and the report |
| P15 | Release-readiness report and owner approval checklist | `docs/release-readiness.md`, `docs/owner-approval-checklist.md` |
| P16 | Stop before public release or external changes | nothing pushed, published or reconfigured |
