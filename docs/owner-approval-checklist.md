# Owner approval checklist: public release of Nethric AI 0.10.x

Public release is a **separate, owner-approved action**. Nothing in Phase 10 published
anything:
- no GitHub Release;
- no GHCR push;
- no PyPI upload;
- no website deployment;
- no repository setting changed.

Work through this list in order. Each external change needs your explicit go-ahead at
the time.

## A. Decisions only you can make

- [ ] **License:** Apache-2.0 confirmed (`LICENSE`, `NOTICE`, package metadata). Have
      counsel review the dependency license inventory (`docs/supply-chain.md`), including
      LGPL-3.0 psycopg in the images.
- [ ] **Names:**
  - [ ] PyPI `nethric-ai`: unclaimed when checked on 2026-12-23. **Register it only when
        you publish**; names can be taken in the meantime.
  - [ ] Image namespace `ghcr.io/electra956/nethric-*`. The GitHub organisation `nethric`
        belongs to someone else.
  - [ ] Trademark or name clearance for "Nethric AI", if you intend commercial use. This
        has not been researched.
- [ ] **Repository visibility:** public or private. A public repository publishes the
      threat model, deployment docs and source.
- [ ] **Support and disclosure:** accept `SUPPORT.md` (community support, no SLA) and
      `SECURITY.md` (targets, safe harbour wording, no bounty). Enable **Private
      vulnerability reporting** in the repository settings.
- [ ] **Independent security review** (Phase 9 blocker B1): obtained and resolved, or the
      risk is consciously accepted for a release candidate that is explicitly not for
      production client use.

## B. Repository configuration (external changes; you perform or approve each)

- [ ] Grant your Git credential the `workflow` scope, or add the workflows through the
      web UI, so `.github/workflows/*` can be pushed.
- [ ] Create environment **`release`** with required reviewer = you. Restrict it to tags
      `v*`.
- [ ] Create environment **`pypi`** with required reviewer = you.
- [ ] On PyPI, add a *pending trusted publisher*:
  - project `nethric-ai`;
  - owner `electra956`;
  - repository `NethricAI`;
  - workflow `release.yml`;
  - environment `pypi`.
- [ ] Optional: try TestPyPI first with a separate environment.
- [ ] Branch protection on `main`: require the `ci` checks.

## C. Before tagging

- [ ] `ci.yml` is green on `main`: tests, PostgreSQL migrations, eval gates, CLI matrix
      3.10/3.12/3.13, e2e on Ubuntu 22.04 and 24.04, SAST, SCA, secrets, Trivy, SBOM,
      licenses.
- [ ] `docs/release-readiness.md` reviewed, and every "not verified" item accepted or
      closed.
- [ ] The version in `cli/pyproject.toml` and `cli/src/nethric_ai/__init__.py` matches
      the tag. The `DEFAULT_PRODUCT_VERSION` image tag exists in the release.
- [ ] `docs/release-notes.md` and `CHANGELOG.md` finalised.

## D. Release (each step needs your approval in GitHub)

1. [ ] Push tag `v0.10.0rc1` (or the final version).
2. [ ] `release` workflow: *build* and *verify* pass (checksums, clean install, lifecycle
       with upgrade and rollback).
3. [ ] **Approve** environment `release`. This pushes images to GHCR (private by default),
       signs them by digest, signs `SHA256SUMS`, writes provenance attestations, and
       creates a **draft** GitHub Release.
4. [ ] Verify the draft before publishing:
   ```bash
   sha256sum -c SHA256SUMS
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-identity-regexp 'https://github.com/electra956/NethricAI/.github/workflows/release.yml@refs/tags/v.*' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
   cosign verify ghcr.io/electra956/nethric-backend@<digest> \
     --certificate-identity-regexp 'https://github.com/electra956/NethricAI/.*' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   gh attestation verify nethric_ai-*.whl --repo electra956/NethricAI
   ```
5. [ ] **Publish** the draft GitHub Release (manual button).
6. [ ] Change the GHCR package visibility to public, if intended (manual).
7. [ ] **Approve** environment `pypi`: the wheel and sdist upload to PyPI.
8. [ ] Smoke test from the public channels on a clean host: `pipx install nethric-ai`,
       then `doctor`, `setup`, `start`, `status`.

## E. Not part of this release (do not claim)

- **No compliance claims:** no certification (SOC 2, ISO 27001, etc.) and no WCAG
  conformance.
- **No performance claims:** no benchmark or performance comparison with other products.
- **No production-readiness claim** for client deployments until the Phase 9 blockers are
  closed.
