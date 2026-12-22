# Decision log (ADRs)

Format: ID · date · status · decision · rationale · consequences.

---

### ADR-001 · 2026-12-22 · Accepted · Permanent contract lives in CLAUDE.md
**Decision:** The requirements supplied with the Phase 1 prompt pack are codified verbatim
in intent as `CLAUDE.md` and bind all phases.
**Rationale:** The "permanent contract" and "Version 3 technical reference" named in the
prompt were **not present** in the repository (it was empty). The requirement list in
the prompt pack is the best available source.
**Consequences:** When the original contract/V3 reference is supplied, reconcile and record
differences as a new ADR. Open item in `PHASE_HANDOFF.md`.

### ADR-002 · 2026-12-22 · Accepted · Adopt the recommended stack, introduced incrementally
**Decision:** React, TypeScript, Tailwind, React Flow (frontend); Python 3.12, FastAPI,
Pydantic v2, SQLAlchemy + Alembic, PostgreSQL + pgvector (backend); Playwright (browser);
LangGraph + LangChain-compatible model adapters, optional redacted LangSmith; python-docx;
Docker Compose; Typer CLI; uv for packaging/locking.
**Phase 1 installs only:** `pydantic`, `fastapi` (runtime); `pytest`, `httpx`, `mypy`, `ruff`
(dev). Resolved versions are locked in `backend/uv.lock` (Pydantic 2.14.4, FastAPI 0.168.4,
pytest 9.2.0, mypy 2.5.0, ruff 0.17.8).
**Rationale:** Minimal dependencies; each component is added in the phase that first
needs it, with its compatibility verified against official docs at that time.
**Consequences:** Redis and Neo4j remain optional and out of core until a phase justifies
them via ADR.

### ADR-003 · 2026-12-22 · Accepted · Python 3.12 as the backend runtime
**Decision:** Target Python 3.12 (`requires-python >=3.12`), even though 3.14 is installed.
**Rationale:** Broadest compatibility across the planned stack (LangGraph, Playwright,
psycopg, pgvector clients).
**Consequences:** uv pins the interpreter for the venv. Revisit when all dependencies
support newer versions.

### ADR-004 · 2026-12-22 · Accepted · HMAC-signed, request-bound policy decisions
**Decision:** The policy service signs each `AuthorizationDecision` (HMAC-SHA256) over its
canonical JSON, including the request digest. The gate verifies the signature, binding,
expiry and single use before executing.
**Rationale:** Executors must not trust the caller that carries a decision (which may be
an LLM-driven workflow). Symmetric keys suffice while policy and gate share a trust
domain.
**Consequences:** If the gate moves to a separate service/host, switch to asymmetric
signatures (Ed25519) so the gate holds only a verification key. Recorded as a
follow-up.

### ADR-005 · 2026-12-22 · Accepted · Three independent service identities
**Decision:** `svc.policy`, `svc.approval` and `svc.audit` each have separate keys. The
composition root rejects shared identities.
**Rationale:** Compromise or misuse of one function (e.g. policy) must not allow forging
another's artifacts (audit entries, approvals).

### ADR-006 · 2026-12-22 · Accepted · Reject-don't-normalise target parsing
**Decision:** Targets with credentials, encoded separators, dot segments, non-ASCII or
numeric-obfuscated hosts are rejected outright. Scope matching is exact on scheme, host
and port, with opt-in subdomains and segment-boundary path prefixes.
**Rationale:** Normalisation differences between our parser and the HTTP client or
browser are a classic scope-bypass source.
**Consequences:** Some legitimate but unusual URLs need analyst rewriting. IDN targets
need explicit punycode scope entries.

### ADR-007 · 2026-12-22 · Accepted · Active validation is absent, not just disabled
**Decision:** The default catalog declares no `ACTIVE_VALIDATION` capability.
`PolicyConfig.active_validation_enabled=False`, and the registry and gate refuse to enable
or wire one while it is false. Contract invariants force such capabilities to be
lab-only, `LAB_ONLY` network and approval-required.
**Rationale:** Contract §1: automated validation only in explicitly isolated local labs.

### ADR-008 · 2026-12-22 · Accepted · Phase 1 ships with workers disabled
**Decision:** `PolicyConfig.workers_enabled=False` by default, so every decision includes
`WORKERS_DISABLED`. No handlers are registered. The API is GET-only.
**Rationale:** The Phase 1 prompt requires that workers not be enabled. Tests that
exercise allow paths construct a non-default config explicitly, and a test asserts the
shipped config denies even a perfect request.

### ADR-009 · 2026-12-22 · Accepted · In-memory reference implementations behind interfaces
**Decision:** Audit, blob store, ledgers and registries are in-memory in Phase 1.
**Rationale:** Prove semantics with tests before choosing schemas. Durable
implementations (PostgreSQL, Alembic migrations) come in Phase 2 behind the same
interfaces.

### ADR-010 · 2026-12-22 · Superseded by ADR-011 · Frontend scaffold deferred to Phase 4
**Decision:** `frontend/` holds only its boundary README in Phase 1.
**Rationale:** No API surface for the UI to consume yet. Scaffolding it now would add
unverified dependencies.

### ADR-011 · 2026-12-22 · Accepted · Phase 2 application platform scope
**Decision:** Per owner Phase 2 instructions, Phase 2 delivers the React/TypeScript
dashboard (superseding ADR-010), FastAPI write API with auth and project isolation,
PostgreSQL + Alembic persistence, Model Gateway with encrypted secret storage and a
deterministic mock provider, versioned Prompt/Skill/Tool/Agent registries (with initial
reviewed prompts and `SKILL.md` files), backend-driven task/status events, and Docker
Compose development startup.
**Safety state unchanged:** `PolicyConfig.workers_enabled=False`,
`PolicyConfig.active_validation_enabled=False`, and no capability handlers are registered.
Target scanning, browsing and active validation remain deferred to later phases.

### ADR-012 · 2026-12-22 · Accepted · Scoped httpx usage for Model Gateway adapters only
**Decision:** Move `httpx` to runtime dependencies and permit importing it **exclusively**
under `secassess/models/`. All other packages (`contracts`, `policy`, `security`, `audit`,
`execution`, `api`, `storage`, `registries`) remain prohibited from importing raw HTTP,
socket, subprocess or browser modules.
**Controls:** Model adapters use explicit timeouts, disable redirects, enforce
`DataHandling.external_processing_allowed` for external providers, never place API keys
in URLs, and redact all error details before returning or logging.

### ADR-013 · 2026-12-22 · Accepted · PostgreSQL primary with SQLite local/test parity
**Decision:** Use SQLAlchemy 2.x with Alembic migrations targeting PostgreSQL
(`psycopg[binary]`) in Docker Compose and production. All column types remain portable so
automated tests and local non-Docker development can run against SQLite when PostgreSQL
is unavailable.
**Consequences:** Live PostgreSQL/Docker verification remains pending until Docker or
PostgreSQL is installed in the development environment (tracked in `PHASE_HANDOFF.md`).

### ADR-014 · 2026-12-22 · Accepted · Built-in HMAC sessions and Fernet secret vault
**Decision:** Authenticate human users in Phase 2 using per-user salted `scrypt` password
hashes and HMAC-SHA256 signed expiring bearer/cookie session tokens (derived from a
dedicated `svc.auth` signing key), with pluggable principal resolution for future OIDC.
Encrypt stored provider API keys using `cryptography.fernet.Fernet` (AES-128-CBC +
HMAC-SHA256) with a backend-controlled master key (`SECASSESS_MASTER_KEY`).
**Consequences:** Raw secrets never leave the backend vault; API responses return masked
hints only. Production deployments must supply persistent keys from a secret manager.
