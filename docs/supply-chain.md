# Supply-chain and static-analysis record (release candidate, 2026-12-23)

All results below are **real output** from this workstation (Windows, Python 3.12). CI
(`.github/workflows/ci.yml`) is configured to repeat the same checks on Linux, plus
container scanning, but it has **not run yet**.

## Artefacts in this folder

| File | Content |
|---|---|
| `requirements-runtime.txt` | locked runtime dependencies (`uv export --frozen --no-dev --all-extras --no-emit-project`), 69 packages |
| `sbom-python.cdx.json` | CycloneDX 1.6 SBOM of the runtime Python dependencies (69 components), `cyclonedx-py 6.1.1` |
| `sbom-frontend.cdx.json` | CycloneDX 1.5 SBOM of the production npm dependencies (25 components), `npm sbom --omit dev` |
| `licenses-python.csv` | license inventory from installed package metadata (`deploy/license_inventory.py`) |

Image SBOMs are produced in CI (`anchore/sbom-action`) once images are built.

## Results

| Check | Tool | Result |
|---|---|---|
| SAST (Python) | bandit 1.8.6, `-ll` | 0 high, 0 medium after fixes. 23 low were reviewed and accepted: 19 × B101 (`assert` used for type narrowing, not access control), 3 × B105 (false positives on enum strings and the throwaway demo password), 1 × B110 (deliberate `pass` in the browser settle loop) |
| SAST (patterns) | semgrep | not run locally; configured in CI |
| SCA (Python) | pip-audit 2.9.0 `--strict` | **5 advisories found, then fixed**: cryptography 46.0.7 (PYSEC-2026-3552/3553/3554, GHSA-537c-gmf6-5ccf) → 51.0.1; pypdf 6.21.4 (GHSA-vxwm-8m4v-3m2w, crafted-PDF memory exhaustion, relevant to Knowledge Hub uploads) → 7.4.2. Re-run: **no known vulnerabilities** |
| SCA (npm) | npm audit | 0 vulnerabilities (production and dev) |
| Secret scanning | detect-secrets 1.5.0 (working tree); a regex scan of git history for AWS, Anthropic, OpenAI, GitHub and Slack key formats and private keys | 97 detect-secrets hits, all triaged as non-secrets: SHA-256 digests (catalog lock, eval results, SBOM), synthetic tokens in `test_redaction_boundary.py`, placeholder passwords (`change-me-local-dev-only`, the CI-only DB password), enum names containing "password". History: only the synthetic test fixtures. gitleaks is configured in CI |
| Container scanning | Trivy | not run (no Docker locally); configured in CI to fail on fixable HIGH/CRITICAL |
| License policy | `deploy/license_policy.py` | **OK** |

## License inventory summary (runtime Python)

| License | Packages |
|---|---|
| MIT and variants | 30 |
| BSD-3-Clause / BSD-2-Clause | 19 |
| Apache-2.0 and dual-licensed Apache/MIT/BSD | 13 |
| MPL-2.0 (certifi; meteorjson as MPL-2.0 AND (Apache-2.0 OR MIT)) | 2 |
| LGPL-3.0-only (psycopg, psycopg-binary) | 2 |
| PSF-2.0 | 1 |
| Platform-conditional (uvloop: not on Windows; tzdata: Windows only; httpx2-jsfetch: Emscripten only) | 3 |

Frontend production dependencies: MIT (15), ISC (9), BSD-3-Clause (1).

### Policy and reviewed exceptions

- **Denied:** AGPL, SSPL, GPL-3 (except LGPL), Commons Clause, BUSL, and unknown licenses.
- **LGPL-3.0 (psycopg):** accepted. It is an unmodified, dynamically imported library.
  The image keeps it replaceable (separate site-packages). Distribute the license text
  with images.
- **MPL-2.0:** accepted (file-level copyleft; unmodified).
- **Exceptions** (`deploy/license_policy.py`) cover *absence only*:
  - `uvloop` is not installed on Windows. The Linux CI job installs it and checks it.
  - `httpx2-jsfetch` is Emscripten-only.
  - `tzdata` is Windows-only (`sys_platform == 'win32'`), so it is absent on Linux CI and in
    images. Its installed metadata on Windows declares Apache-2.0 (checked 2026-12-24).

  An installed copy of any of them is still checked.

This is an engineering inventory, not legal advice. Have counsel confirm the policy
before you distribute images to clients.
