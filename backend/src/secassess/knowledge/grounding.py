"""Source-grounded references for security objectives (test cases).

A reference is a citation to an APPROVED chunk the reader may see, found either through
reviewed knowledge-graph relationships (``method="graph"``) or hybrid retrieval with a
query built from the objective (``method="hybrid"``). References are evidence for *why a
review objective matters*; they never change scope, coverage state or authorization.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from secassess.contracts.knowledge import (
    Citation,
    CollectionStatus,
    DocumentStatus,
    SourceType,
)
from secassess.contracts.mapping import TestCase, TestCaseCatalog

from .embeddings import tokenize
from .graph import KnowledgeGraph
from .hub import KnowledgeHub, NotFoundError, Reader

# Hybrid references must clear all three floors. Calibrated on the Phase 5 corpus with the
# local hashing embedder (true matches: vector >= 0.53, keyword >= 15; noise: vector <= 0.35,
# keyword <= 8). Re-calibrate when the embedding model changes (see ADR-027).
MIN_KEYWORD = 3.0  # absolute BM25 floor
RELATIVE_KEYWORD = 0.5  # at least half of the best hit's keyword score
MIN_VECTOR = 0.45  # cosine similarity floor
REFERENCE_SOURCES = frozenset({SourceType.BOOK, SourceType.PDF, SourceType.CHECKLIST,
                               SourceType.RESEARCH, SourceType.SOP, SourceType.PERSONAL_NOTE})


@dataclass(frozen=True)
class Reference:
    citation: Citation
    via: str
    method: Literal["graph", "hybrid"]
    score: float

    def as_dict(self) -> dict[str, object]:
        c = self.citation
        return {"method": self.method, "via": self.via, "score": self.score,
                "document_id": c.document_id, "document_title": c.document_title,
                "chunk_id": c.chunk_id, "locator": c.locator, "quote": c.quote,
                "citation": c.model_dump(mode="json")}


class GroundingService:
    def __init__(self, *, hub: KnowledgeHub, graph: KnowledgeGraph,
                 catalog: Callable[[], TestCaseCatalog]) -> None:
        self._hub = hub
        self._graph = graph
        self._catalog = catalog

    def _case(self, test_case_id: str) -> TestCase:
        tc = next((t for t in self._catalog().test_cases if t.id == test_case_id), None)
        if tc is None:
            raise NotFoundError("test case not found")
        return tc

    def references(self, reader: Reader, test_case_id: str, *, limit: int = 5) -> list[Reference]:
        tc = self._case(test_case_id)
        out: list[Reference] = []
        seen: set[str] = set()
        terms = set(tokenize(tc.title))
        for link in self._graph.objective_sources(reader, tc.id):
            if link.chunk_id in seen:
                continue
            meta = self._hub.chunk_meta(link.chunk_id)
            if meta is None:
                continue
            ch, doc = meta
            try:
                col = self._hub.get_collection(reader, doc.collection_id)
            except NotFoundError:
                continue
            if doc.status is not DocumentStatus.APPROVED or col.status is not (
                CollectionStatus.ACTIVE
            ):
                continue
            seen.add(ch.id)
            out.append(Reference(self._hub._citation(doc, ch, ch.text, terms),
                                 link.via, "graph", 1.0))
        query = " ".join([tc.title, tc.security_objective, *tc.cwe, *tc.owasp])
        result = self._hub.search(reader, query, top_k=limit * 2, source_types=REFERENCE_SOURCES)
        best = max((h.keyword_score for h in result.hits), default=0.0)
        floor = max(MIN_KEYWORD, RELATIVE_KEYWORD * best)
        for hit in result.hits:
            if (hit.citation.chunk_id in seen or hit.keyword_score < floor
                    or hit.vector_score < MIN_VECTOR):
                continue
            if hit.suspicious_instructions:
                continue  # searchable with a flag, but never offered as a justification
            seen.add(hit.citation.chunk_id)
            out.append(Reference(hit.citation, f"hybrid retrieval for {tc.id}", "hybrid",
                                 hit.score))
        return out[:limit]
