# Phase 5 acceptance evidence

Status: **Passed** (2026-12-23) on this workstation, with explicit limitations: PostgreSQL,
Neo4j, Tesseract (OCR) and Docker are **not installed** here. The pgvector DDL was verified
by offline Alembic rendering, the PostgreSQL candidate query by compilation, and the Neo4j
mirror against a fake driver. None of them ran against a live server.

**Acceptance statement:** *Approved documents can be indexed, retrieved and linked to
relevant feature security objectives with valid citations; revoked or unauthorized
documents cannot be retrieved.*

## Commands (real output)

| Command | Result |
|---|---|
| `backend\.venv\Scripts\python.exe -m pytest -o addopts="" -q -p no:warnings` | **249 passed** in 153s (226 Phase 1–4 + 23 Phase 5) |
| `backend\.venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\src` | `Success: no issues found in 98 source files` |
| `uv run --no-sync ruff check src tests scripts` (in `backend/`) | `All checks passed!` |
| `npm --prefix frontend run build` | `tsc -b && vite build`: 0 errors |
| Alembic `0004_phase5_knowledge` on SQLite | upgrade, downgrade and re-upgrade OK |
| Alembic `0004` rendered for PostgreSQL (`--sql`) | `CREATE EXTENSION IF NOT EXISTS vector;` … `embedding vector NOT NULL` |
| UI check (seeded through the API, served, headless Chromium screenshots) | Knowledge Hub (collections, documents, cited search, relationship review, memory) and feature panel references rendered |

## Retrieval quality (reproducible, local embeddings)

| Measure | Result | Source |
|---|---|---|
| Labelled queries (6), correct chunk rank | all rank 1 → **MRR 1.0** (floor 0.9) | `test_retrieval_relevance` |
| Objective references (6 objectives with a matching source) | exactly the expected document/section | `test_hybrid_references_are_precise_and_skip_injected_sources` |
| Objectives without a matching source (3) | no reference (no weak matches) | same |

The corpus is small and hand-made, so these numbers are a regression baseline, not a
general quality claim. Grounding thresholds were calibrated on this corpus (ADR-027).

## Criteria → evidence

| # | Criterion | Evidence |
|---|---|---|
| E1 | Knowledge Hub: books, PDFs, notes, checklists, research, SOPs, descriptive skills | `SourceType`; `seed_corpus` covers all source types |
| E2 | Safe parsing/OCR of declared formats; bounded ingestion | `knowledge/parsing.py`; `test_declared_formats_are_enforced_and_bounded` (format mismatch, NUL, UTF-8, broken/encrypted PDF, page without text layer, pluggable OCR) |
| E3 | Metadata, source/page references | `DocumentMetadata`, chunk page/line/section; `test_citations_are_valid_and_detect_change` (p. 1, lines 7–10 "Session cookies") |
| E4 | Indexing jobs, duplicates, re-indexing, deletion | `test_ingest_index_duplicate_reindex_delete` |
| E5 | Hybrid search (pgvector + keyword), permission-filtered ranking, configurable embedder | `knowledge/hub.py` (SQL permission filter → cosine + BM25 → RRF); `EmbeddingVector`; `test_postgres_candidate_query_compiles`; `HttpEmbeddingAdapter` |
| E6 | Neo4j GraphRAG (optional) with concepts, requirements, weaknesses, controls, test cases, methodologies, sources | `knowledge/graph.py`; `test_graph_seeded_from_reviewed_catalog_and_separate`, `test_neo4j_mirror_uses_parameterised_cypher_and_approved_only` |
| E7 | Application graph kept separate; features linked to approved objectives | separate tables and `kg_` ids; feature detail → test cases → `GroundingService.references`; `test_feature_objectives_link_to_cited_sources`; UI check |
| E8 | Approved collections assigned to agents | `test_agents_read_only_assigned_collections` |
| E9 | Retrieved instructions never authority; documents never get tool permissions | `test_metadata_cannot_carry_tool_permissions`, `test_prompt_injection_in_documents_has_no_authority` |
| E10 | Review required for extracted relationships and candidate skill updates | `test_extracted_relationships_need_review`, `test_skill_proposals_are_reviewed_drafts_with_references` |
| E11 | Reviewed, versioned memory tied to runs and evidence; project-scoped, revocable, private by default | `test_memory_private_reviewed_versioned_revocable` |
| E12 | Historical findings need current evidence | `test_historical_findings_need_current_evidence` |
| E13 | No automatic accumulation of payloads or evasion methods | `test_memory_refuses_payloads_evasion_and_agents` |
| E14 | Revoked knowledge not retrievable | `test_citations_are_valid_and_detect_change`, `test_revoked_collection_is_not_retrievable`, `test_grounding_respects_revocation_and_permissions` |
| E15 | Cross-project isolation, private documents | `test_cross_project_isolation_and_private_documents`, `test_external_embedding_is_gated`, `test_knowledge_api_end_to_end` |
| E16 | Skill Registry and feature-to-test mapping with source-grounded references | `/api/v1/registries/skill/{id}/ground`, `/documents/{id}/skill-proposal`; `references` on each test case in the feature detail API and UI |
