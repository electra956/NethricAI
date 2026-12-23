"""Security knowledge graph (GraphRAG) — logically separate from the application graph.

Nodes: concepts (OWASP categories, objective areas), requirements, weaknesses (CWE),
controls, test cases (catalog), methodologies (review methods) and sources (chunks).
Edges carry a review state. Relationships seeded from the reviewed test-case catalog are
APPROVED with provenance ``seed:catalog@<version>``. Relationships *extracted* from
documents are CANDIDATE until a human reviews them, and only APPROVED edges are used for
retrieval or mirrored to Neo4j. The only link to the application graph is computed at
query time: feature → mapped test cases (catalog) → this graph.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import select

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, canonical_json, sha256_hex
from secassess.contracts.knowledge import (
    DocumentStatus,
    KgEdge,
    KgEdgeKind,
    KgNode,
    KgNodeKind,
    KnowledgeChunk,
    KnowledgeDocument,
    ReviewState,
    Visibility,
)
from secassess.contracts.mapping import TestCaseCatalog
from secassess.storage.db import Database
from secassess.storage.orm import KgEdgeRow, KgNodeRow

from .hub import KnowledgeHub, KnowledgePermissionError, NotFoundError, Reader

EXTRACTOR_ID = "extractor:rule-mentions@1.0.0"
OWASP_LABELS = {
    "A01:2021": "Broken Access Control", "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection", "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration", "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
    "API1:2023": "Broken Object Level Authorization", "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery", "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management", "API10:2023": "Unsafe Consumption of APIs",
}
_CWE = re.compile(r"\bCWE-(\d{1,5})\b")
_OWASP = re.compile(r"\b(A(?:0[1-9]|10):2021|API(?:[1-9]|10):2023)\b")
_TC = re.compile(r"\bTC-[A-Z]{2,5}-\d{3}\b")


def kg_id(kind: KgNodeKind, key: str, scope: str) -> str:
    return "kg_" + sha256_hex(canonical_json([kind.value, key, scope]))[:32]


def kg_edge_id(source: str, kind: KgEdgeKind, target: str) -> str:
    return "kge_" + sha256_hex(canonical_json([source, kind.value, target]))[:32]


class GraphMirror(Protocol):
    def sync(self, nodes: list[KgNode], edges: list[KgEdge]) -> None: ...


@dataclass(frozen=True)
class SourceLink:
    chunk_id: str
    via: str  # human-readable reason, e.g. "TC-AUTH-002 addresses CWE-307"
    edge_id: str


class KnowledgeGraph:
    def __init__(self, *, db: Database, hub: KnowledgeHub, audit: AuditSink,
                 mirror: GraphMirror | None = None) -> None:
        self._db = db
        self._hub = hub
        self._audit = audit
        self._mirror = mirror

    # --------------------------------------------------------------- persistence
    def _put_node(self, n: KgNode) -> None:
        with self._db.session() as s:
            if s.get(KgNodeRow, n.id) is None:
                s.add(KgNodeRow(id=n.id, kind=n.kind.value, scope=n.scope,
                                record_json=n.model_dump(mode="json")))

    def _put_edge(self, e: KgEdge) -> bool:
        with self._db.session() as s:
            if s.get(KgEdgeRow, e.id) is not None:
                return False
            s.add(KgEdgeRow(id=e.id, source=e.source, target=e.target, status=e.status.value,
                            scope=e.scope, evidence_chunk_id=e.evidence_chunk_id,
                            record_json=e.model_dump(mode="json")))
        return True

    def node(self, kind: KgNodeKind, key: str, label: str, *, scope: str = "global",
             provenance: str) -> KgNode:
        n = KgNode(id=kg_id(kind, key, scope), kind=kind, key=key, label=label[:300],
                   scope=scope, provenance=provenance)
        self._put_node(n)
        return n

    def edges(self, *, status: ReviewState | None = None,
              scopes: Iterable[str] | None = None) -> list[KgEdge]:
        with self._db.session() as s:
            q = select(KgEdgeRow)
            if status is not None:
                q = q.where(KgEdgeRow.status == status.value)
            if scopes is not None:
                q = q.where(KgEdgeRow.scope.in_(list(scopes)))
            rows = s.execute(q).scalars().all()
        return [KgEdge.model_validate(r.record_json) for r in rows]

    def nodes_by_id(self, ids: Iterable[str]) -> dict[str, KgNode]:
        with self._db.session() as s:
            rows = s.execute(select(KgNodeRow).where(KgNodeRow.id.in_(list(ids)))).scalars()
            return {r.id: KgNode.model_validate(r.record_json) for r in rows}

    # ------------------------------------------------------------------- seeding
    def seed_from_catalog(self, catalog: TestCaseCatalog) -> int:
        """Idempotent, single-transaction seed of reviewed catalog relationships."""
        prov = f"seed:catalog@{catalog.version}"
        nodes: dict[str, KgNode] = {}
        edges: dict[str, KgEdge] = {}

        def n(kind: KgNodeKind, key: str, label: str) -> KgNode:
            node = KgNode(id=kg_id(kind, key, "global"), kind=kind, key=key,
                          label=label[:300], scope="global", provenance=prov)
            nodes.setdefault(node.id, node)
            return node

        for tc in catalog.test_cases:
            t = n(KgNodeKind.TEST_CASE, tc.id, f"{tc.id} {tc.title}")
            targets = [
                (KgEdgeKind.CATEGORIZED_AS, n(KgNodeKind.CONCEPT, f"area:{tc.objective_area}",
                                              tc.objective_area.replace("_", " "))),
                (KgEdgeKind.USES_METHOD, n(KgNodeKind.METHODOLOGY, tc.review_method.value,
                                           tc.review_method.value.replace("_", " "))),
            ]
            targets += [(KgEdgeKind.ADDRESSES, n(KgNodeKind.WEAKNESS, cwe, cwe))
                        for cwe in tc.cwe]
            targets += [(KgEdgeKind.CATEGORIZED_AS, n(
                KgNodeKind.CONCEPT, ref, f"{ref} {OWASP_LABELS.get(ref, '')}".strip()))
                for ref in tc.owasp]
            for kind, target in targets:
                e = KgEdge(id=kg_edge_id(t.id, kind, target.id), kind=kind, source=t.id,
                           target=target.id, status=ReviewState.APPROVED, provenance=prov,
                           scope="global")
                edges[e.id] = e
        with self._db.session() as s:
            have_n = set(s.execute(select(KgNodeRow.id).where(
                KgNodeRow.id.in_(list(nodes)))).scalars())
            have_e = set(s.execute(select(KgEdgeRow.id).where(
                KgEdgeRow.id.in_(list(edges)))).scalars())
            for node in nodes.values():
                if node.id not in have_n:
                    s.add(KgNodeRow(id=node.id, kind=node.kind.value, scope=node.scope,
                                    record_json=node.model_dump(mode="json")))
            new_edges = [e for e in edges.values() if e.id not in have_e]
            for e in new_edges:
                s.add(KgEdgeRow(id=e.id, source=e.source, target=e.target, status=e.status.value,
                                scope=e.scope, evidence_chunk_id=None,
                                record_json=e.model_dump(mode="json")))
        if new_edges:
            self._sync_mirror()
        return len(new_edges)

    # ---------------------------------------------------------------- extraction
    def extract_candidates(self, doc: KnowledgeDocument, chunks: list[KnowledgeChunk]) -> int:
        """Rule-based mention extraction → CANDIDATE edges that need human review."""
        if doc.status is not DocumentStatus.APPROVED:
            return 0
        scope = doc.collection_id
        added = 0
        for ch in chunks:
            mentions: list[tuple[KgNodeKind, str]] = [
                (KgNodeKind.WEAKNESS, f"CWE-{m}") for m in _CWE.findall(ch.text)]
            mentions += [(KgNodeKind.CONCEPT, m) for m in _OWASP.findall(ch.text)]
            mentions += [(KgNodeKind.TEST_CASE, m) for m in _TC.findall(ch.text)]
            if not mentions:
                continue
            src = self.node(KgNodeKind.SOURCE, ch.id,
                            f"{doc.title} ({ch.section or ch.page_start or ch.line_start})",
                            scope=scope, provenance=EXTRACTOR_ID)
            for kind, key in dict.fromkeys(mentions):
                target = KgNode(id=kg_id(kind, key, "global"), kind=kind, key=key,
                                label=key, scope="global", provenance=EXTRACTOR_ID)
                self._put_node(target)  # no-op when the seeded node exists
                added += self._put_edge(KgEdge(
                    id=kg_edge_id(src.id, KgEdgeKind.DESCRIBES, target.id),
                    kind=KgEdgeKind.DESCRIBES, source=src.id, target=target.id,
                    status=ReviewState.CANDIDATE, provenance=EXTRACTOR_ID, scope=scope,
                    evidence_chunk_id=ch.id))
        return added

    def candidates(self, reader: Reader) -> list[KgEdge]:
        scopes = [c.id for c in self._hub.readable_collections(reader)]
        return self.edges(status=ReviewState.CANDIDATE, scopes=scopes)

    def review_edge(self, *, actor: Principal, reader: Reader, edge_id: str,
                    approve: bool) -> KgEdge:
        with self._db.session() as s:
            row = s.get(KgEdgeRow, edge_id)
        if row is None:
            raise NotFoundError("edge not found")
        e = KgEdge.model_validate(row.record_json)
        if e.status is not ReviewState.CANDIDATE:
            raise ValueError("only candidate relationships can be reviewed")
        c = self._hub.get_collection(reader, e.scope)  # NotFound if unreadable
        allowed = actor.kind is PrincipalKind.HUMAN and (
            (c.visibility is Visibility.PRIVATE and actor.id == c.owner_id)
            or (c.visibility is not Visibility.PRIVATE
                and (actor.has_role(Role.REVIEWER) or actor.has_role(Role.ADMIN)))
        )
        if not allowed:
            raise KnowledgePermissionError("relationship review needs a human reviewer")
        e = e.model_copy(update={
            "status": ReviewState.APPROVED if approve else ReviewState.REJECTED,
            "reviewed_by": actor.id})
        with self._db.session() as s:
            row2 = s.get(KgEdgeRow, edge_id)
            assert row2 is not None
            row2.status, row2.record_json = e.status.value, e.model_dump(mode="json")
        self._audit.append(actor=actor, action=AuditAction.KNOWLEDGE_GRAPH,
                           outcome=e.status.value, project_id=c.project_id, subject_id=e.id,
                           details={"kind": e.kind.value, "chunk": e.evidence_chunk_id})
        self._sync_mirror()
        return e

    # ------------------------------------------------------------------- queries
    def objective_sources(self, reader: Reader, test_case_id: str) -> list[SourceLink]:
        """Approved, readable source chunks linked to a test case (directly or via its
        weaknesses/concepts)."""
        tc = kg_id(KgNodeKind.TEST_CASE, test_case_id, "global")
        approved = self.edges(status=ReviewState.APPROVED)
        related = {tc: test_case_id}
        nodes = self.nodes_by_id({e.target for e in approved if e.source == tc})
        for e in approved:
            if e.source == tc and e.kind in {KgEdgeKind.ADDRESSES, KgEdgeKind.CATEGORIZED_AS}:
                n = nodes.get(e.target)
                if n is not None and not n.key.startswith("area:"):
                    related[e.target] = n.key
        readable = {c.id for c in self._hub.readable_collections(reader)}
        out: list[SourceLink] = []
        for e in approved:
            if (e.kind is KgEdgeKind.DESCRIBES and e.target in related
                    and e.scope in readable and e.evidence_chunk_id):
                via = (f"{test_case_id} (cited directly)" if e.target == tc
                       else f"{test_case_id} → {related[e.target]}")
                out.append(SourceLink(e.evidence_chunk_id, via, e.id))
        return out

    def _sync_mirror(self) -> None:
        if self._mirror is None:
            return
        edges = self.edges(status=ReviewState.APPROVED)
        ids = {e.source for e in edges} | {e.target for e in edges}
        self._mirror.sync(list(self.nodes_by_id(ids).values()), edges)


# ------------------------------------------------------------------ Neo4j (optional)
_LABELS = {k: "K" + k.value.title().replace("_", "") for k in KgNodeKind}  # fixed labels
_RELS = {k: k.value.upper() for k in KgEdgeKind}


class Neo4jMirror:
    """Mirror APPROVED knowledge-graph items into Neo4j with parameterised Cypher.

    Labels/relationship types come only from fixed enums (never from document text), all
    values are parameters, and nodes are prefixed ``K*`` so they never mix with any other
    graph. Requires the optional ``graph`` extra and a reachable Neo4j (not verified live on
    the Phase 5 workstation).
    """

    def __init__(self, driver: Any, database: str = "neo4j") -> None:
        self._driver = driver
        self._database = database

    def sync(self, nodes: list[KgNode], edges: list[KgEdge]) -> None:
        approved = [e for e in edges if e.status is ReviewState.APPROVED]
        with self._driver.session(database=self._database) as session:
            for n in nodes:
                session.run(
                    f"MERGE (x:{_LABELS[n.kind]} {{id: $id}}) "
                    "SET x.key = $key, x.label = $label, x.scope = $scope, "
                    "x.provenance = $provenance",
                    id=n.id, key=n.key, label=n.label, scope=n.scope, provenance=n.provenance,
                )
            for e in approved:
                session.run(
                    f"MATCH (a {{id: $source}}), (b {{id: $target}}) "
                    f"MERGE (a)-[r:{_RELS[e.kind]} {{id: $id}}]->(b) "
                    "SET r.scope = $scope, r.provenance = $provenance, r.chunk = $chunk",
                    source=e.source, target=e.target, id=e.id, scope=e.scope,
                    provenance=e.provenance, chunk=e.evidence_chunk_id,
                )

    def objective_chunk_ids(self, test_case_key: str, scopes: list[str]) -> list[str]:
        query = (
            "MATCH (t:KTestCase {key: $key})-[:ADDRESSES|CATEGORIZED_AS*0..1]->(n) "
            "MATCH (s:KSource)-[r:DESCRIBES]->(n) WHERE r.scope IN $scopes "
            "RETURN DISTINCT r.chunk AS chunk"
        )
        with self._driver.session(database=self._database) as session:
            return [rec["chunk"] for rec in session.run(query, key=test_case_key, scopes=scopes)]
