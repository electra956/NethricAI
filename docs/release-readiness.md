# Release-readiness report: Nethric AI 0.10.0rc1

**Prepared:** 2026-12-24.
**Scope:** Phase 10 (packaging and distribution).

**Verdict:**
- **Ready for owner review as a release candidate.**
- **Not published:** no GitHub Release, GHCR push, PyPI upload, website deployment or
  repository-setting change was made. Publication is a separate, owner-approved action
  (`docs/owner-approval-checklist.md`).
- **Not a production-readiness claim** for client deployments: the Phase 9 blockers
  remain (§6).

## 1. Acceptance criteria

| Criterion | Status | Evidence |
|---|---|---|
| A clean install is verified | **Met** on Linux x86_64 (Ubuntu 24.04, WSL2, Docker Engine 29.1.3, Compose 2.40.3), CLI only on Windows 11 | §2, `docs/release-evidence/e2e-lifecycle-0.10.0rc1.txt` |
| A compatible upgrade is verified | **Met:** 0.8.0 (schema `0007`) → 0.10.0 (schema `0008`), with data preserved, plus rollback and re-upgrade | §2 |
| Documents match the supported commands | **Met:** the reference is generated from the code; a test checks every `nethric-ai` mention in 11 documents, plus a negative control | `cli/tests/test_docs_match_cli.py` |
| Verified artifacts | **Partly met:** wheel and sdist checked (`twine`), checksummed, SBOM, licenses and vulnerabilities checked; images built and labelled. **Signing and provenance are configured but have not run** (CI only) | §3 |
| Mandatory security tests pass | **Met:** backend 319/319; all 17 mandatory evaluation gates; CLI 32 passed; lifecycle 41/41 | §4 |
| Public release is a separate approved action | **Met:** nothing published; `release.yml` publishes only after the `release` and `pypi` environment approvals, and as a draft | `.github/workflows/release.yml` |

## 2. Lifecycle tested on real Docker (final run: 41 passed, 0 failed)

**Environment:**
- Windows 11, WSL2 kernel 6.6.114.1, Ubuntu 24.04.5 x86_64, 16 vCPU, 9.7 GB RAM.
- Docker Engine 29.1.3 (Ubuntu `docker.io`), Compose 2.40.3, Buildx 0.30.1.

**Images:** built from source and tagged as release images, not pulled:
- `nethric-backend:0.10.0` (442 MB; user 10001; Apache-2.0 label);
- `nethric-edge:0.10.0` (72.9 MB; user 101);
- `nethric-backend:0.8.0` and `nethric-edge:0.8.0`, built from commit `483110b`.

**CLI:** the wheel `nethric_ai-0.10.0rc1`, installed into a fresh virtualenv.

| Scenario | Result |
|---|---|
| Fresh install: `doctor` (no config) → `setup --non-interactive` → `doctor` | pass; `secrets.env` mode 0600 |
| Port conflict (a socket bound on the HTTPS port) | `start` refused with exit 2 before any container started |
| Missing download consent (no terminal, no `--yes`) | refused with exit 3; nothing pulled |
| Start 0.8.0; HTTP → HTTPS redirect keeps the port and path | pass |
| Backup → change data → restore; restore without consent refused (exit 3) | pass; signed audit chain verified after restore; data back to the backup state |
| Tampered backup | refused (checksum mismatch, exit 1) |
| Upgrade 0.8.0 → 0.10.0: consent refused, then given | pass; migration `0007_phase8_reports → 0008_phase9_hardening`; data preserved |
| Rollback to 0.8.0 | pass; schema back to `0007`; data from after the upgrade discarded, as documented |
| Re-upgrade, `restart`, `stop`/`start` | pass; data persists |
| `logs`, `support-bundle --include-logs` | pass; the audit key is absent from the bundle (redaction) |
| `uninstall` (keep data) → `start` → `uninstall --purge-data --purge-backups` | volume kept, then data intact, then volume purged |

**Also verified on real hosts:**
- **Missing prerequisites:** on Windows 11 (no Docker) and on Ubuntu (before Docker was
  installed), `doctor` reports what is missing with a remedy and exit 2. Every command
  that needs Docker refuses with exit 2. Nothing is installed.
- **Your running deployment:** a persistent deployment at `https://localhost:8443`
  (loopback) is ready, with database and audit chain OK, and reachable from Windows. The
  redirect from `http://localhost:8080/...` goes to `https://localhost:8443/...`.

## 3. Artifacts

| Artifact | SHA-256 | Checks |
|---|---|---|
| `nethric_ai-0.10.0rc1-py3-none-any.whl` | `ab9ec0dc4e718ce75eddba519b6971623157b04530bc301022eb48657793b6e3` | `twine check` PASSED; contains compose assets, LICENSE, entry point; PEP 639 `License-Expression: Apache-2.0` |
| `nethric_ai-0.10.0rc1.tar.gz` | `c8189fd8d2747871e30e2d7a807ee100bdef97e33e830123b142ec4caab52ffb` | `twine check` PASSED |
| CLI SBOM (`sbom-nethric-ai-cli.cdx.json`, CycloneDX) | `c336ac82520f6ea2f442dfd5f7559650c5ecc7861f7e39282b59a4bad6d89ab9` | — |

- **CLI dependencies:**
  - licenses MIT, BSD, Apache-2.0, ISC, PSF-2.0 and MIT-0; license policy OK;
  - `pip-audit --strict`: no known vulnerabilities.
- **Backend:** dependency SBOM, license inventory and audit as recorded in
  `docs/supply-chain.md` (Phase 9). The Phase 10 change (`SECASSESS_ROOT_DIR`) adds no
  dependency.
- **Package name:** `nethric-ai` was unclaimed on PyPI when checked on 2026-12-23. That
  can change before publication.
- **Not done:**
  - **Signing and provenance:** keyless signing (cosign) and SLSA provenance run only in
    `release.yml`, which needs a pushed tag and approved environments. No local
    signatures exist.
  - **Image scanning and image SBOMs:** Trivy and image SBOMs run in CI only, and were not
    run locally (Docker Hub was unreliable from this host, and a scanner image download
    was not attempted).
  - **Demo image:** `nethric-demo` was **not built or tested**.

## 4. Mandatory security tests

| Suite | Result |
|---|---|
| Backend pytest (incl. Phase 9 adversarial, isolation, hardening) | 319 passed |
| Evaluation gates (`python -m evals.run`), owner-confirmed thresholds | 17/17 mandatory gates pass (`eval-20261224T033545Z`) |
| CLI pytest (consent, ports, prerequisites, redaction, update/rollback ordering, docs-vs-CLI, timeouts, redirect) | 32 passed, 1 skipped (a document checked by another test) |
| mypy strict / ruff | clean (backend 124 files, CLI 13 files) |
| Lifecycle on Docker | 41/41 |

## 5. Defects found by Phase 10 testing (all fixed and re-verified)

1. **Compose files were invalid on current Docker Compose.** `pids_limit` plus
   `deploy.resources.limits` is rejected by Compose 2.40. This also affected the Phase 9
   `deploy/compose.prod.yml`, which therefore could never have started. Fixed; all three
   compose files validate.
2. **Restore verification depended on the running version's image.** Versions before
   0.9 have no verifier. The CLI now verifies with its own product version's verifier.
3. **Slow-host failure.** On this WSL2 host, starting a container took 16–29 s and
   importing the app about 44 s, so the backend outlived its 20 s health-check start
   period and dependent services stalled. Fixed:
   - non-editable install with build-time bytecode, so 124 app modules ship precompiled
     (previously 0);
   - a 180 s start period;
   - an explicit `SECASSESS_ROOT_DIR`, so prompts and skills are still found after the
     install change (verified: catalog of 31 test cases, both directories present).
4. **Uncaught subprocess timeouts** printed a traceback on a busy host. They now produce
   an exit-124 error with a message (regression test added).
5. **HTTP → HTTPS redirect dropped a non-443 port.** It is now rendered per deployment and
   mounted read-only over the image default (regression and lifecycle checks added).
6. **Transient Docker Hub resets** made the first download fail. The CLI now retries
   pulls up to 3 times, and its message points at the network.
7. **Test hygiene:** CLI tests assumed default ports were free; they now pick free ports.
   The lifecycle script now stops at the first critical failure.

## 6. Not verified, and open blockers

**Platforms** (see `docs/install.md`):
- native Ubuntu 22.04/24.04 (CI-configured, not executed);
- Docker Desktop on Windows or macOS;
- arm64 (no images built);
- rootless Docker and Podman;
- CLI on Python 3.10, 3.11 and 3.13 (CI matrix configured; tested only on 3.12).

**Features not exercised:**
- the `egress` and `monitoring` profiles (config validated with `docker compose config`;
  services never started);
- `network.tls=provided`;
- the containerized demo (`start --demo`);
- interactive wizard prompts (the non-interactive path and validation are tested).

**Release mechanics never run:**
- `ci.yml`, `release.yml`, cosign signing, attestations, GHCR push, PyPI trusted
  publishing;
- `gh attestation verify` and `cosign verify` against real artifacts.

**Phase 9 blockers that remain (they prevent a production-readiness claim):**
- no independent security review;
- no MFA or SSO;
- the browser worker is not in its own sandbox container;
- login throttling is per process;
- no secret-manager integration;
- evaluations cover rule-based agents on synthetic fixtures only.

**Performance:** on this WSL2 host the backend needs roughly 1–2 minutes to become ready,
because I/O is slow inside the VM. No performance claim is made, and faster hosts were not
measured.

**Compliance:** no compliance, accessibility-conformance or performance claims are made
(`docs/accessibility.md`, `docs/localization.md`).

## 7. Recommendation

1. **Push and fix CI:** push the branch with workflow permission and make `ci.yml` green
   (the native Ubuntu e2e matrix, the CLI Python matrix, Trivy, gitleaks, semgrep).
2. **Decide on the open items:**
   - build and test `nethric-demo`, or drop `--demo` from 0.10.0rc1;
   - decide on the independent review (Phase 9 blocker B1).
3. **Release:** follow `docs/owner-approval-checklist.md`. Tag `v0.10.0rc1`, approve
   `release` (draft plus signatures), verify, publish the draft, then approve `pypi`.
