# Phase handoff

## Current phase: 5 (RAG, GraphRAG & Reviewed Cross-Run Memory): **checkpoint passed with stated infrastructure limitations**
Date: 2026-12-23. **Stop at the Phase 5 checkpoint. Do not start Phase 6 without owner approval.**

Phase 5 follows the owner's Phase 5 prompt (ADR-025). The agents/LangGraph phase moves to
Phase 6; see `docs/roadmap.md`.

### Verification (real output)
| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **249 passed** (226 Phase 1–4 + 23 Phase 5), 153s |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 98 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `npm --prefix frontend run build` | 0 errors |
| Alembic `0004_phase5_knowledge` (SQLite) | upgrade, downgrade and re-upgrade OK |
| Alembic `0004` rendered offline for PostgreSQL | emits `CREATE EXTENSION IF NOT EXISTS vector` and `embedding vector` |
| UI check | Demo DB seeded through the API, served, screenshotted with headless Chromium: Knowledge Hub and feature-panel references render |

**Retrieval quality** (local embeddings, small hand-made corpus):
- **Labelled queries:** MRR **1.0** on 6 queries.
- **Objective references:** the exact expected source for 6 objectives, and *no*
  reference for 3 objectives that have no matching source.

Criteria E1–E16 are mapped to evidence in `docs/acceptance/phase-5.md`.

### Delivered in Phase 5
- **Knowledge Hub** (`secassess/knowledge/hub.py`):
  - **Collections:** GLOBAL, PROJECT or PRIVATE, each revocable.
  - **Documents:** books, PDFs, personal notes, checklists, research, SOPs and agent
    skills, uploaded as declared PDF, Markdown or text.
  - **Parsing:** bounded and safe (format/bytes mismatch refused, encrypted PDFs refused,
    page/char limits).
  - **Indexing:** page/line/section-aware chunks; indexing jobs; exact and near-duplicate
    detection; re-indexing when the embedding model changes (stale chunks excluded until
    then).
  - **Deletion:** tombstones; chunks, vectors, encrypted bytes and derived relationships
    are removed.
  - **Approval:** reviewer ≠ uploader; the owner approves private notes.
- **Hybrid retrieval:**
  - Permission filtered in SQL before ranking, then cosine + BM25 fused by reciprocal rank.
  - Each hit carries a citation (document, sha256, chunk, page/lines/section, quote), and
    citations can be re-validated (revocation, edits and forged quotes are detected).
  - Instruction-like text is flagged.
- **Embeddings:** local deterministic hashing embedder by default; OpenAI-compatible and
  Ollama adapters. The external-processing gate covers indexing *and* queries.
- **pgvector:** `EmbeddingVector` (pgvector on PostgreSQL, JSON on SQLite) with the
  PostgreSQL candidate query; no new database dependency.
- **Security knowledge graph** (`knowledge/graph.py`):
  - Seeded from the reviewed catalog: test cases, CWE weaknesses, OWASP concepts, objective
    areas, methodologies.
  - Rule-based extraction from approved documents creates CANDIDATE relationships that
    need reviewer approval.
  - Optional `Neo4jMirror` (approved items only, parameterised Cypher, `K*` labels).
  - Separate from the application graph.
- **Source grounding** (`knowledge/grounding.py`):
  - Each test case gets graph-linked and precise hybrid references, permission-filtered
    per user.
  - Shown on every test case in the feature detail (API + UI) and at
    `GET /api/v1/testcases/{id}/references`.
  - Injection-flagged chunks are never offered as references.
- **Agents:** knowledge collections are assigned per agent and project. A private
  collection can be assigned only by its owner. `build_agent_context` fences and cites
  retrieved text.
- **Skill Registry:**
  - Approved `agent_skill` documents become *draft* skill versions with source references
    (no capabilities, `grants_authority=False`).
  - Existing skills can get grounded draft versions.
  - The registry now refuses self-review of knowledge-derived entries.
- **Memory** (`knowledge/memory.py`):
  - Human-written, project-scoped, private by default.
  - Reviewed: project visibility needs an independent reviewer.
  - Versioned (supersede), revocable, tied to the source engagement/run and to verified
    evidence.
  - Payload and evasion content is refused.
  - Recalled historical findings require *current* evidence from a later engagement and
    are never auto-confirmed.
- **API** `api/knowledge_routes.py`; **UI** `frontend/src/components/knowledge/KnowledgeHubView.tsx`
  (collections, upload, review/revoke/re-index/delete, cited search, relationship review,
  memory).
- **Persistence:** migration `0004` (collections, documents, chunks, encrypted blobs, jobs,
  assignments, KG nodes/edges, memory).
- **Dependencies:** `pypdf` (runtime); `neo4j` (optional extra `graph`).

### Changes to earlier-phase code
- `registries/service.py`: knowledge-derived entries cannot be reviewed by their proposer
  (additive check).
- `api/mapping_routes.py`: feature detail test cases include `references`.
- `api/platform.py`: knowledge services wired in; the KG is seeded at startup in one
  transaction.

### Shipped safety state (unchanged)
- Workers are disabled by default; active validation is disabled; capabilities start
  disabled.
- External processing is off by default, and the default embedder is local.

### Open items / blockers
1. **Not installed on this workstation: PostgreSQL/pgvector, Neo4j, Tesseract, Docker.**
   - **pgvector:** the DDL was verified offline and the query compiled; neither ran live.
   - **HNSW/IVF index:** an ANN index needs a fixed dimension per model and has not been
     created.
   - **Neo4j:** tested against a fake driver only.
   - **OCR:** only the engine interface exists. Pages without a text layer are reported as
     a limitation.
2. **Hashing embeddings are lexical**, not semantic. Grounding thresholds are calibrated
   to this corpus and must be re-calibrated for a real embedding model (ADR-027). The
   relevance set is tiny (6 queries).
3. **Scale:** the portable search scores up to 20,000 candidate chunks in Python per
   query, and feature detail computes references per test case on each request. Fine at
   fixture scale; on PostgreSQL use the pgvector candidate query, and cache references
   for large engagements.
4. **Parsing isolation:** pypdf runs in-process with size and page limits. A malicious PDF
   could still be slow; a separate sandboxed parsing worker is recommended before
   accepting untrusted uploads at scale.
5. **Knowledge blob key:** without `SECASSESS_MASTER_KEY`, a random key is generated per
   process, so stored bytes (re-indexing only) are unreadable after a restart. Production
   must set the key.
6. **UI:** analysts see review buttons they are not allowed to use (the backend refuses
   with 403). The memory UI covers propose/review only; revalidation is API-only.
7. **Carried over:** egress proxy, `mapping.http_fetch` handler, uv trampoline notice,
   missing original source documents (ADR-001), Starlette `httpx2` deprecation warning.

### Next phase (6), once approved
Agents and workflows: a LangGraph planner proposing `ActionRequest`s from observations,
uncovered coverage pairs and *assigned, cited* knowledge via `build_agent_context`; a
prompt review workflow; model-assisted classification as `basis=inferred`; redacted
opt-in tracing; and an evaluation suite (prompt injection over the Phase 5 corpus).
