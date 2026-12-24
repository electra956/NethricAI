# Contributing to Nethric AI

Thank you for helping. Nethric AI is a **security** tool, so contributions are held to its
project contract ([CLAUDE.md](CLAUDE.md)). This page summarises the rules contributors
meet most often.

## Ground rules

- **Authorized use only.** Do not add capabilities for arbitrary-target exploitation,
  evasion of protective controls (WAF, IDS or rate-limit bypass), or unrestricted
  shell or network tools.
- **Policy outside the model.** Agents may *propose* actions. Only the deterministic
  policy service authorizes them, and execution happens only through the execution gate.
  Never route around either.
- **Controls are not test obstacles.** Never weaken or remove a control to make a test
  pass. Record the blocker instead (`PHASE_HANDOFF.md`).
- **No fabricated results.** Use real test output only. Do not invent vulnerabilities,
  metrics, screenshots or benchmark claims.
- **Secrets never leave their boundary.** No credentials in code, tests, logs, prompts or
  fixtures; use `SecretRef` and the redaction helpers.

## Development setup

```bash
git clone https://github.com/electra956/NethricAI.git
cd NethricAI/backend && uv sync --extra browser   # Python 3.12, locked dependencies
cd ../frontend && npm ci
cd ../cli && uv sync                              # nethric-ai CLI (Python 3.10+)
```

See [docs/install.md](docs/install.md) and the developer section of the
[README](README.md#method-c-developer-installation).

## Coding standards

| Area | Standard | Check |
|---|---|---|
| Python | Pydantic v2 contracts, `mypy --strict`, ruff (line length 100) | `uv run mypy` · `uv run ruff check src tests` |
| Tests | `pytest`; every new control needs a negative test | `uv run pytest` |
| Frontend | TypeScript strict build | `npm --prefix frontend run build` |
| CLI docs | `docs/cli-reference.md` is generated | `cd cli && uv run python -m nethric_ai.docgen > ../docs/cli-reference.md` |
| Dependencies | Locked (`uv.lock`, `package-lock.json`); license policy | `deploy/license_policy.py` |

## Changes that need an ADR

Record a decision in [docs/decisions.md](docs/decisions.md) **before** you implement any
of these:

- a new capability. It also needs a catalog entry (disabled by default), negative tests
  for its scope and network boundary, and an explicit admin enable step;
- any change to the policy service, execution gate, approvals, audit chain or project
  isolation;
- a new external data flow (model, embedding or trace provider), or a new optional
  service.

## Pull requests

1. **Scope:** keep each PR focused, and describe *what* changed and *why*.
2. **Checks:** CI must pass: tests, types, lint, evaluation gates and security scans
   (`.github/workflows/ci.yml`).
3. **Security review:** a maintainer reviews every change that touches
   `backend/src/secassess/{policy,execution,audit,security}`, authentication, project
   isolation, the CLI's consent logic or the deployment profiles, with the threat model
   ([docs/threat-model.md](docs/threat-model.md)) in mind.
4. **Docs and tests:** update the documentation and tests in the same PR.

## Reporting bugs and requesting features

- **Bugs:** open a GitHub issue with `nethric-ai version`, the relevant `nethric-ai doctor`
  output and reproduction steps. Never include client data or credentials.
- **Features:** open an issue labelled `enhancement` describing the use case and how it
  stays within authorized use.
- **Security vulnerabilities:** report them **privately**; see [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the project's
[Apache-2.0 license](LICENSE).
