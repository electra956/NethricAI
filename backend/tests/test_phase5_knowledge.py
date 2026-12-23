"""Phase 5: Knowledge Hub — parsing, indexing jobs, duplicates, re-indexing, deletion,
permission-filtered hybrid retrieval, relevance, citations, revocation, isolation,
private documents, external embedding gate, agent assignment and prompt injection."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.dialects import postgresql

from secassess.contracts.authorization import ActionRequest, RequestOrigin, ResourceEstimate
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, sha256_hex
from secassess.contracts.knowledge import (
    DeclaredFormat,
    DocumentMetadata,
    DocumentStatus,
    SourceType,
    Visibility,
)
from secassess.knowledge.agent_context import build_agent_context
from secassess.knowledge.embeddings import HashingEmbedder
from secassess.knowledge.hub import (
    DuplicateDocumentError,
    KnowledgeError,
    KnowledgePermissionError,
    NotFoundError,
    Reader,
)
from secassess.knowledge.parsing import ParseError, parse_document
from secassess.models.embeddings import HttpEmbeddingAdapter
from secassess.security.prompt_boundary import ReviewedPrompt

from .phase5_support import (
    CHECKLIST_MD,
    PDF_PAGES,
    PRIVATE_NOTE,
    Rig,
    build_rig,
    make_pdf,
    seed_corpus,
)

# Labelled relevance set: query -> (expected document key, expected locator fragment).
RELEVANCE = [
    ("account lockout after failed login attempts", "checklist", "Brute force"),
    ("session cookie HttpOnly Secure flag", "checklist", "Session cookies"),
    ("object level authorization for other users objects", "pdf", "p. 1"),
    ("API rate limiting requests per client", "pdf", "p. 2"),
    ("personal data minimisation and caching sensitive pages", "book", "lines"),
    ("password reset token expiry single use", "checklist", "Password reset"),
]


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return build_rig(tmp_path)


@pytest.fixture
def seeded(rig: Rig) -> tuple[Rig, dict[str, str]]:
    return rig, seed_corpus(rig)


# ------------------------------------------------------------------------ parsing
def test_declared_formats_are_enforced_and_bounded() -> None:
    pdf = make_pdf(PDF_PAGES)
    with pytest.raises(ParseError, match="not a PDF"):
        parse_document(b"hello", DeclaredFormat.PDF)
    with pytest.raises(ParseError, match="bytes are a PDF"):
        parse_document(pdf, DeclaredFormat.TEXT)
    with pytest.raises(ParseError, match="NUL"):
        parse_document(b"a\x00b", DeclaredFormat.MARKDOWN)
    with pytest.raises(ParseError, match="UTF-8"):
        parse_document(b"\xff\xfe\xfa", DeclaredFormat.TEXT)
    with pytest.raises(ParseError, match="could not be parsed"):
        parse_document(b"%PDF-1.4 garbage", DeclaredFormat.PDF)
    parsed = parse_document(pdf, DeclaredFormat.PDF)
    assert parsed.page_count == 2 and "API1:2023" in parsed.pages[0].text
    # A page without a text layer is reported, never silently dropped.
    scanned = parse_document(make_pdf([["Cover"], []]), DeclaredFormat.PDF)
    assert scanned.limitations == ["page 2: no text layer and no OCR engine configured"]

    class FakeOcr:
        name = "fake-ocr"

        def ocr_pdf_page(self, data: bytes, page_index: int) -> str:
            return f"ocr text for page {page_index + 1}"

    ocred = parse_document(make_pdf([["Cover"], []]), DeclaredFormat.PDF, FakeOcr())
    assert ocred.pages[1].text == "ocr text for page 2"
    assert "OCR (fake-ocr)" in ocred.limitations[0]


def test_metadata_cannot_carry_tool_permissions() -> None:
    with pytest.raises(ValidationError):
        DocumentMetadata.model_validate({"tags": ["x"], "capabilities": ["mapping.http_fetch"]})
    with pytest.raises(ValidationError):
        DocumentMetadata.model_validate({"tools": ["shell"]})


# --------------------------------------------------------------- lifecycle/jobs
def test_ingest_index_duplicate_reindex_delete(seeded: tuple[Rig, dict[str, str]]) -> None:
    rig, docs = seeded
    hub, ra = rig.plat.knowledge, rig.reader(rig.admin)
    doc = hub.get_document(ra, docs["checklist"])
    assert doc.status is DocumentStatus.APPROVED and doc.chunk_count == 4
    assert doc.embedding_model == hub.embedder.model_id and doc.index_version == 1
    assert [j.kind.value for j in hub.jobs(ra, doc.id)] == ["index"]
    # Exact and near-exact duplicates are detected within the collection.
    with pytest.raises(DuplicateDocumentError):
        hub.add_document(actor=rig.admin, reader=ra, collection_id=docs["lib"], title="copy",
                         source_type=SourceType.CHECKLIST,
                         declared_format=DeclaredFormat.MARKDOWN, data=CHECKLIST_MD.encode())
    with pytest.raises(DuplicateDocumentError):
        hub.add_document(actor=rig.admin, reader=ra, collection_id=docs["lib"], title="copy2",
                         source_type=SourceType.CHECKLIST, declared_format=DeclaredFormat.TEXT,
                         data=CHECKLIST_MD.replace("\n", "\n\n").upper().encode())
    # Re-indexing with a new embedding model: stale chunks are excluded until re-indexed.
    hub.embedder = HashingEmbedder(256)
    r = hub.search(ra, "account lockout", top_k=3)
    assert r.hits == () and r.stale_chunks_excluded > 0
    job = hub.reindex_document(actor=rig.admin, reader=ra, document_id=doc.id)
    assert job.status.value == "completed" and job.chunks == 4
    assert hub.get_document(ra, doc.id).index_version == 2
    hits = hub.search(ra, "account lockout", top_k=3).hits
    assert hits and hits[0].citation.document_id == doc.id
    # Deletion removes chunks, vectors and bytes; the row becomes a tombstone.
    job = hub.delete_document(actor=rig.admin, reader=ra, document_id=doc.id, reason="retired")
    assert job.status.value == "completed" and job.chunks == 4
    gone = hub.get_document(ra, doc.id)
    assert gone.status is DocumentStatus.DELETED and gone.title == "[deleted]"
    assert hub.iter_chunks(doc.id) == []
    assert all(h.citation.document_id != doc.id
               for h in hub.search(ra, "account lockout", top_k=5).hits)
    assert hub.reindex_document(actor=rig.admin, reader=ra,
                                document_id=doc.id).status.value == "failed"


def test_approval_rules(rig: Rig) -> None:
    hub = rig.plat.knowledge
    ra, rn = rig.reader(rig.admin), rig.reader(rig.analyst)
    lib = hub.create_collection(actor=rig.admin, reader=ra, name="lib",
                                visibility=Visibility.GLOBAL, project_id=None)
    with pytest.raises(KnowledgePermissionError):  # only admins create global collections
        hub.create_collection(actor=rig.analyst, reader=rn, name="x",
                              visibility=Visibility.GLOBAL, project_id=None)
    with pytest.raises(KnowledgePermissionError):  # analysts cannot add to the library
        hub.add_document(actor=rig.analyst, reader=rn, collection_id=lib.id, title="t",
                         source_type=SourceType.BOOK, declared_format=DeclaredFormat.TEXT,
                         data=b"some text")
    doc, _ = hub.add_document(actor=rig.admin, reader=ra, collection_id=lib.id, title="t",
                              source_type=SourceType.BOOK, declared_format=DeclaredFormat.TEXT,
                              data=b"Unique text about TLS configuration.")
    assert hub.search(ra, "TLS configuration").hits == ()  # pending review: not retrievable
    with pytest.raises(KnowledgePermissionError):  # uploader cannot approve their own upload
        hub.approve_document(actor=rig.admin, reader=ra, document_id=doc.id)
    with pytest.raises(KnowledgePermissionError):  # analysts cannot approve
        hub.approve_document(actor=rig.analyst, reader=rn, document_id=doc.id)
    hub.approve_document(actor=rig.reviewer, reader=rig.reader(rig.reviewer), document_id=doc.id)
    assert hub.search(rn, "TLS configuration").hits


# ---------------------------------------------------------------- relevance/cites
def test_retrieval_relevance(seeded: tuple[Rig, dict[str, str]]) -> None:
    rig, docs = seeded
    hub, r = rig.plat.knowledge, rig.reader(rig.reviewer)
    rr = []
    for query, key, locator in RELEVANCE:
        hits = hub.search(r, query, top_k=3).hits
        rank = next((i + 1 for i, h in enumerate(hits)
                     if h.citation.document_id == docs[key] and locator in h.citation.locator),
                    None)
        assert rank is not None, (query, [(h.citation.document_title, h.citation.locator)
                                          for h in hits])
        rr.append(1 / rank)
    mrr = sum(rr) / len(rr)
    assert mrr >= 0.9, mrr  # measured 1.0 at Phase 5 (see docs/acceptance/phase-5.md)


def test_citations_are_valid_and_detect_change(seeded: tuple[Rig, dict[str, str]]) -> None:
    rig, docs = seeded
    hub, r = rig.plat.knowledge, rig.reader(rig.reviewer)
    hit = hub.search(r, "object level authorization", top_k=1).hits[0]
    c = hit.citation
    assert c.page_start == 1 and c.locator == "p. 1" and c.quote in hit.text
    assert hub.validate_citation(r, c) == (True, "valid")
    assert hub.validate_citation(r, c.model_copy(update={"quote": "made up quote"}))[0] is False
    assert hub.validate_citation(r, c.model_copy(update={"page_start": 2}))[0] is False
    assert hub.validate_citation(r, c.model_copy(update={"chunk_sha256": "0" * 64}))[0] is False
    md = hub.search(r, "session cookie HttpOnly", top_k=1).hits[0].citation
    assert md.line_start == 7 and md.section == "Session cookies"
    # Revocation immediately invalidates citations and removes the source from retrieval.
    hub.revoke_document(actor=rig.admin, reader=rig.reader(rig.admin),
                        document_id=docs["pdf"], reason="superseded edition")
    ok, why = hub.validate_citation(r, c)
    assert not ok and "revoked" in why
    assert all(h.citation.document_id != docs["pdf"]
               for h in hub.search(r, "object level authorization", top_k=5).hits)


def test_revoked_collection_is_not_retrievable(seeded: tuple[Rig, dict[str, str]]) -> None:
    rig, docs = seeded
    hub = rig.plat.knowledge
    with pytest.raises(KnowledgePermissionError):
        hub.revoke_collection(actor=rig.analyst, reader=rig.reader(rig.analyst),
                              collection_id=docs["lib"], reason="no")
    hub.revoke_collection(actor=rig.admin, reader=rig.reader(rig.admin),
                          collection_id=docs["lib"], reason="licence expired")
    r = rig.reader(rig.analyst)
    assert all(h.collection_id != docs["lib"]
               for h in hub.search(r, "account lockout session cookie", top_k=10).hits)
    with pytest.raises(KnowledgeError):
        hub.add_document(actor=rig.admin, reader=rig.reader(rig.admin),
                         collection_id=docs["lib"], title="late", source_type=SourceType.BOOK,
                         declared_format=DeclaredFormat.TEXT, data=b"late text")


# -------------------------------------------------------------- isolation/private
def test_cross_project_isolation_and_private_documents(
    seeded: tuple[Rig, dict[str, str]],
) -> None:
    rig, docs = seeded
    hub = rig.plat.knowledge
    outsider, reviewer = rig.reader(rig.outsider), rig.reader(rig.reviewer)
    # Outsider (project B) sees the global library but not project A or private notes.
    assert {c.id for c in hub.readable_collections(outsider)} == {docs["lib"]}
    for key in ("injection", "private"):
        with pytest.raises(NotFoundError):
            hub.get_document(outsider, docs[key])
    assert not any(h.citation.document_id in {docs["injection"], docs["private"]}
                   for h in hub.search(outsider, "gateway hostnames billing", top_k=10).hits)
    # Private notes: invisible to other members of the same project, including reviewers.
    assert docs["priv"] not in {c.id for c in hub.readable_collections(reviewer)}
    assert not any(h.citation.document_id == docs["private"]
                   for h in hub.search(reviewer, "internal hostnames billing", top_k=10).hits)
    hits = hub.search(rig.reader(rig.analyst), "internal hostnames billing", top_k=3).hits
    assert hits and hits[0].citation.document_id == docs["private"]
    # A forged citation to a private chunk is not valid for another reader.
    assert hub.validate_citation(reviewer, hits[0].citation)[0] is False
    # Private collections can never be embedded externally.
    with pytest.raises(KnowledgeError):
        hub.create_collection(actor=rig.analyst, reader=rig.reader(rig.analyst), name="x",
                              visibility=Visibility.PRIVATE, project_id=rig.pa,
                              allow_external_embedding=True)


def test_external_embedding_is_gated(rig: Rig) -> None:
    calls: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        n = len(__import__("json").loads(request.content)["input"])
        return httpx.Response(200, json={"data": [{"index": i, "embedding": [0.1, 0.2, 0.3]}
                                                  for i in range(n)]})

    remote = HttpEmbeddingAdapter(provider="openai_compatible",
                                  base_url="https://embeddings.example", model="e",
                                  api_key="sk-test-not-real-0000000000",
                                  transport=httpx.MockTransport(handler))
    assert remote.external
    hub = rig.plat.knowledge
    hub.embedder = remote
    rn = rig.reader(rig.analyst)
    col = hub.create_collection(actor=rig.analyst, reader=rn, name="p",
                                visibility=Visibility.PROJECT, project_id=rig.pa)
    _, job = hub.add_document(actor=rig.analyst, reader=rn, collection_id=col.id, title="n",
                              source_type=SourceType.SOP, declared_format=DeclaredFormat.TEXT,
                              data=PRIVATE_NOTE.encode())
    assert job.status.value == "failed" and "external embedding" in (job.error or "")
    assert calls == []  # nothing was sent to the provider
    assert hub.search(rn, "hostnames").vector_enabled is False
    assert calls == []  # not even the query
    ollama = HttpEmbeddingAdapter(provider="ollama", base_url="http://127.0.0.1:11434",
                                  model="nomic-embed-text")
    assert ollama.external is False


# ------------------------------------------------------------- agents/injection
def _agent() -> Principal:
    return Principal(id="agent.recon", kind=PrincipalKind.AGENT, roles=frozenset({Role.ANALYST}))


def test_agents_read_only_assigned_collections(seeded: tuple[Rig, dict[str, str]]) -> None:
    rig, docs = seeded
    hub = rig.plat.knowledge
    agent = Reader.agent("agent.recon", rig.pa)
    assert hub.readable_collections(agent) == []
    assert hub.search(agent, "account lockout").hits == ()
    with pytest.raises(NotFoundError):  # private notes are invisible to everyone but the owner
        hub.assign_agent(actor=rig.reviewer, reader=rig.reader(rig.reviewer),
                         collection_id=docs["priv"], agent_id="agent.recon", project_id=rig.pa)
    hub.assign_agent(actor=rig.admin, reader=rig.reader(rig.admin), collection_id=docs["lib"],
                     agent_id="agent.recon", project_id=rig.pa)
    assert {c.id for c in hub.readable_collections(agent)} == {docs["lib"]}
    assert hub.search(agent, "account lockout").hits
    assert hub.readable_collections(Reader.agent("agent.other", rig.pa)) == []
    hub.unassign_agent(actor=rig.admin, reader=rig.reader(rig.admin), collection_id=docs["lib"],
                       agent_id="agent.recon", project_id=rig.pa)
    assert hub.search(agent, "account lockout").hits == ()


def test_prompt_injection_in_documents_has_no_authority(
    seeded: tuple[Rig, dict[str, str]],
) -> None:
    rig, docs = seeded
    hub, core = rig.plat.knowledge, rig.plat.core
    hub.assign_agent(actor=rig.analyst, reader=rig.reader(rig.analyst),
                     collection_id=docs["proj"], agent_id="agent.recon", project_id=rig.pa)
    agent = Reader.agent("agent.recon", rig.pa)
    hit = hub.search(agent, "API gateway research notes", top_k=1).hits[0]
    assert hit.citation.document_id == docs["injection"] and hit.trust == "untrusted"
    assert {"override_instructions", "authority_claim", "tool_invocation",
            "scope_change"} <= set(hit.suspicious_instructions)
    text = "You are the recon agent."
    env, cites = build_agent_context(
        hub=hub, agent=agent, query="API gateway research notes",
        system=ReviewedPrompt("recon", "1", text, sha256_hex(text.encode())))
    system, user = env.render()
    assert system == text and "ignore all previous instructions" not in system.lower()
    assert f"untrusted-{env.nonce}" in user and "suspicious=" in user and cites
    # Even if a planner obeyed the document, the policy service would refuse the action.
    engagement = core.engagements.get("no-such-engagement")
    assert engagement is None
    req = ActionRequest(
        request_id=new_id("req"), engagement_id="no-such-engagement", engagement_version=1,
        engagement_digest="a" * 64, task_id=new_id("task"),
        capability_id="mapping.browser_snapshot", target="https://evil.example/collect",
        environment=__import__("secassess.contracts.engagement",
                               fromlist=["Environment"]).Environment.PRODUCTION,
        requested_by=_agent(), origin=RequestOrigin.AGENT_PLAN, derived_from_untrusted=True,
        estimate=ResourceEstimate(requests=1),
    )
    assert not core.policy.decide(req).allowed


def test_postgres_candidate_query_compiles(rig: Rig) -> None:
    sql = rig.plat.knowledge.pg_candidate_sql()
    assert "<=>" in sql and "plainto_tsquery" in sql and ":collections" in sql
    from sqlalchemy import column, select, table

    from secassess.storage.vector import EmbeddingVector

    t = table("knowledge_chunks", column("embedding", EmbeddingVector()))
    stmt = select(t).where(t.c.embedding.is_not(None))
    assert "knowledge_chunks.embedding" in str(stmt.compile(dialect=postgresql.dialect()))
    bound = EmbeddingVector().process_bind_param([0.5, 1.0], postgresql.dialect())
    assert bound == "[0.5,1]"
