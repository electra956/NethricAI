"""Knowledge Hub: collections, documents, indexing jobs, hybrid retrieval and citations.

Permission model (enforced in every read path, before ranking):
* GLOBAL collections: readable by any authenticated human; written by admins/reviewers.
* PROJECT collections: members of that project.
* PRIVATE collections: the owner only (admins do not override privacy).
* Agents read only collections explicitly *assigned* to them for a project.
* Only APPROVED documents in ACTIVE collections are retrievable; revocation and deletion
  take effect immediately. Chunks embedded with a different model than the current one are
  excluded until re-indexed.

Retrieved text is untrusted data with suspicious-instruction flags; it has no authority.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.fernet import Fernet
from sqlalchemy import delete, select, text

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, sha256_hex, utcnow
from secassess.contracts.knowledge import (
    Citation,
    CollectionStatus,
    DeclaredFormat,
    DocumentMetadata,
    DocumentStatus,
    IndexJob,
    JobKind,
    JobStatus,
    KnowledgeChunk,
    KnowledgeCollection,
    KnowledgeDocument,
    RetrievalHit,
    SourceType,
    Visibility,
)
from secassess.security.redaction import redact_text
from secassess.storage.db import Database
from secassess.storage.orm import (
    AgentKnowledgeAssignmentRow,
    KgEdgeRow,
    KnowledgeBlobRow,
    KnowledgeChunkRow,
    KnowledgeCollectionRow,
    KnowledgeDocumentRow,
    KnowledgeJobRow,
)

from .chunking import chunk_document, text_digest
from .embeddings import EmbeddingAdapter, cosine, tokenize
from .injection import suspicious_markers
from .parsing import OcrEngine, ParseError, parse_document

MAX_CANDIDATES = 20_000
RRF_K = 60
MIN_VECTOR = 0.12


class KnowledgeError(ValueError):
    pass


class KnowledgePermissionError(PermissionError):
    pass


class NotFoundError(LookupError):
    pass


class DuplicateDocumentError(KnowledgeError):
    def __init__(self, existing_id: str) -> None:
        super().__init__(f"duplicate of document {existing_id}")
        self.existing_id = existing_id


@dataclass(frozen=True)
class Reader:
    """Who is reading: a human (with project memberships) or an agent (one project)."""

    principal_id: str
    kind: Literal["human", "agent"]
    project_ids: frozenset[str]
    agent_id: str | None = None

    @classmethod
    def human(cls, user_id: str, project_ids: Iterable[str]) -> Reader:
        return cls(user_id, "human", frozenset(project_ids))

    @classmethod
    def agent(cls, agent_id: str, project_id: str) -> Reader:
        return cls(agent_id, "agent", frozenset({project_id}), agent_id)


@dataclass(frozen=True)
class SearchResult:
    hits: tuple[RetrievalHit, ...]
    searched_collections: int
    vector_enabled: bool
    stale_chunks_excluded: int


def _is_reviewer(p: Principal) -> bool:
    return p.kind is PrincipalKind.HUMAN and (p.has_role(Role.REVIEWER) or p.has_role(Role.ADMIN))


class KnowledgeHub:
    def __init__(
        self,
        *,
        db: Database,
        audit: AuditSink,
        embedder: EmbeddingAdapter,
        blob_key: bytes,
        external_processing_allowed: Callable[[str | None], bool] = lambda _p: False,
        ocr: OcrEngine | None = None,
    ) -> None:
        self._db = db
        self._audit = audit
        self.embedder = embedder
        self._fernet = Fernet(blob_key)
        self._external_ok = external_processing_allowed
        self._ocr = ocr

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _col(row: KnowledgeCollectionRow) -> KnowledgeCollection:
        return KnowledgeCollection.model_validate(row.record_json)

    @staticmethod
    def _doc(row: KnowledgeDocumentRow) -> KnowledgeDocument:
        return KnowledgeDocument.model_validate(row.record_json)

    def _audit_event(self, actor: Principal | Reader, action: AuditAction, outcome: str,
                     project_id: str | None, subject: str, **details: Any) -> None:
        principal = actor if isinstance(actor, Principal) else Principal(
            id=actor.principal_id,
            kind=PrincipalKind.AGENT if actor.kind == "agent" else PrincipalKind.HUMAN,
        )
        self._audit.append(actor=principal, action=action, outcome=outcome,
                           project_id=project_id, subject_id=subject, details=details)

    def _readable(self, reader: Reader, c: KnowledgeCollection) -> bool:
        if c.status is not CollectionStatus.ACTIVE:
            return False
        if reader.kind == "agent":
            return self._assigned(reader, c)
        if c.visibility is Visibility.GLOBAL:
            return True
        if c.project_id not in reader.project_ids:
            return False
        return c.visibility is Visibility.PROJECT or c.owner_id == reader.principal_id

    def _assigned(self, reader: Reader, c: KnowledgeCollection) -> bool:
        if c.visibility is not Visibility.GLOBAL and c.project_id not in reader.project_ids:
            return False
        with self._db.session() as s:
            row = s.execute(select(AgentKnowledgeAssignmentRow).where(
                AgentKnowledgeAssignmentRow.agent_id == reader.agent_id,
                AgentKnowledgeAssignmentRow.collection_id == c.id,
                AgentKnowledgeAssignmentRow.project_id.in_(list(reader.project_ids)),
                AgentKnowledgeAssignmentRow.status == "active",
            )).scalar_one_or_none()
        return row is not None

    def readable_collections(self, reader: Reader) -> list[KnowledgeCollection]:
        with self._db.session() as s:
            rows = s.execute(select(KnowledgeCollectionRow).where(
                KnowledgeCollectionRow.status == CollectionStatus.ACTIVE.value
            )).scalars().all()
        return [c for c in map(self._col, rows) if self._readable(reader, c)]

    def get_collection(self, reader: Reader, collection_id: str) -> KnowledgeCollection:
        with self._db.session() as s:
            row = s.get(KnowledgeCollectionRow, collection_id)
        if row is None:
            raise NotFoundError("collection not found")
        c = self._col(row)
        # Revoked collections stay visible (metadata only) to those who could read them.
        probe = c.model_copy(update={"status": CollectionStatus.ACTIVE})
        if not self._readable(reader, probe):
            raise NotFoundError("collection not found")
        return c

    def _can_manage(self, actor: Principal, c: KnowledgeCollection) -> bool:
        if actor.kind is not PrincipalKind.HUMAN:
            return False
        if c.visibility is Visibility.GLOBAL:
            return _is_reviewer(actor)
        if c.visibility is Visibility.PRIVATE:
            return actor.id == c.owner_id
        return actor.id == c.owner_id or _is_reviewer(actor)

    # -------------------------------------------------------------- collections
    def create_collection(
        self, *, actor: Principal, reader: Reader, name: str, visibility: Visibility,
        project_id: str | None, description: str = "", allow_external_embedding: bool = False,
    ) -> KnowledgeCollection:
        if actor.kind is not PrincipalKind.HUMAN:
            raise KnowledgePermissionError("only humans create knowledge collections")
        if visibility is Visibility.GLOBAL:
            if not actor.has_role(Role.ADMIN):
                raise KnowledgePermissionError("global collections need an admin")
            project_id = None
        else:
            if project_id is None or project_id not in reader.project_ids:
                raise KnowledgePermissionError("project membership required")
        if visibility is Visibility.PRIVATE and allow_external_embedding:
            raise KnowledgeError("private collections are never embedded externally")
        now = utcnow()
        c = KnowledgeCollection(
            id=new_id("kcol"), name=name, description=description, visibility=visibility,
            project_id=project_id, owner_id=actor.id,
            allow_external_embedding=allow_external_embedding, created_at=now,
        )
        with self._db.session() as s:
            s.add(KnowledgeCollectionRow(
                id=c.id, project_id=project_id, owner_id=actor.id, visibility=visibility.value,
                status=c.status.value, record_json=c.model_dump(mode="json"), created_at=now,
            ))
        self._audit_event(actor, AuditAction.KNOWLEDGE_COLLECTION, "created", project_id, c.id,
                          visibility=visibility.value)
        return c

    def revoke_collection(self, *, actor: Principal, reader: Reader, collection_id: str,
                          reason: str) -> KnowledgeCollection:
        c = self.get_collection(reader, collection_id)
        if not self._can_manage(actor, c):
            raise KnowledgePermissionError("not allowed to revoke this collection")
        c = c.model_copy(update={"status": CollectionStatus.REVOKED})
        with self._db.session() as s:
            row = s.get(KnowledgeCollectionRow, collection_id)
            assert row is not None
            row.status, row.record_json = c.status.value, c.model_dump(mode="json")
        self._audit_event(actor, AuditAction.KNOWLEDGE_COLLECTION, "revoked", c.project_id,
                          c.id, reason=reason)
        return c

    # ---------------------------------------------------------------- documents
    def add_document(
        self, *, actor: Principal, reader: Reader, collection_id: str, title: str,
        source_type: SourceType, declared_format: DeclaredFormat, data: bytes,
        metadata: DocumentMetadata | None = None,
    ) -> tuple[KnowledgeDocument, IndexJob]:
        c = self.get_collection(reader, collection_id)
        if c.status is not CollectionStatus.ACTIVE:
            raise KnowledgeError("collection is revoked")
        writable = actor.kind is PrincipalKind.HUMAN and (
            (c.visibility is Visibility.GLOBAL and _is_reviewer(actor))
            or (c.visibility is Visibility.PRIVATE and actor.id == c.owner_id)
            or (c.visibility is Visibility.PROJECT and (actor.has_role(Role.ANALYST)
                                                        or _is_reviewer(actor)))
        )
        if not writable:
            raise KnowledgePermissionError("not allowed to add documents to this collection")
        try:
            parsed = parse_document(data, declared_format, self._ocr)
        except ParseError as exc:
            self._audit_event(actor, AuditAction.KNOWLEDGE_DOCUMENT, "rejected", c.project_id,
                              c.id, why=str(exc))
            raise KnowledgeError(str(exc)) from None
        raw_sha, txt_sha = sha256_hex(data), text_digest(parsed.text)
        with self._db.session() as s:
            dup = s.execute(select(KnowledgeDocumentRow.id).where(
                KnowledgeDocumentRow.collection_id == c.id,
                KnowledgeDocumentRow.status != DocumentStatus.DELETED.value,
                (KnowledgeDocumentRow.sha256 == raw_sha)
                | (KnowledgeDocumentRow.text_sha256 == txt_sha),
            )).scalars().first()
        if dup is not None:
            raise DuplicateDocumentError(dup)
        now = utcnow()
        doc = KnowledgeDocument(
            id=new_id("kdoc"), collection_id=c.id, project_id=c.project_id,
            visibility=c.visibility, owner_id=actor.id, title=title, source_type=source_type,
            declared_format=declared_format, metadata=metadata or DocumentMetadata(),
            sha256=raw_sha, text_sha256=txt_sha, size_bytes=len(data),
            page_count=parsed.page_count, status=DocumentStatus.PENDING_REVIEW,
            limitations=tuple(parsed.limitations[:50]), created_at=now, updated_at=now,
        )
        with self._db.session() as s:
            s.add(KnowledgeDocumentRow(
                id=doc.id, collection_id=c.id, project_id=c.project_id, status=doc.status.value,
                sha256=raw_sha, text_sha256=txt_sha, record_json=doc.model_dump(mode="json"),
                updated_at=now,
            ))
            s.flush()  # parent row first: the blob references it
            s.add(KnowledgeBlobRow(document_id=doc.id, ciphertext=self._fernet.encrypt(data)))
        self._audit_event(actor, AuditAction.KNOWLEDGE_DOCUMENT, "added", c.project_id, doc.id,
                          sha256=raw_sha, source_type=source_type.value)
        job = self._run_job(actor, doc.id, JobKind.INDEX)
        return self._load_doc(doc.id), job

    def _load_doc(self, document_id: str) -> KnowledgeDocument:
        with self._db.session() as s:
            row = s.get(KnowledgeDocumentRow, document_id)
        if row is None:
            raise NotFoundError("document not found")
        return self._doc(row)

    def get_document(self, reader: Reader, document_id: str) -> KnowledgeDocument:
        doc = self._load_doc(document_id)
        self.get_collection(reader, doc.collection_id)  # raises NotFound if unreadable
        return doc

    def list_documents(self, reader: Reader, collection_id: str) -> list[KnowledgeDocument]:
        self.get_collection(reader, collection_id)
        with self._db.session() as s:
            rows = s.execute(select(KnowledgeDocumentRow).where(
                KnowledgeDocumentRow.collection_id == collection_id
            ).order_by(KnowledgeDocumentRow.updated_at)).scalars().all()
        return [self._doc(r) for r in rows]

    def _save_doc(self, doc: KnowledgeDocument) -> None:
        with self._db.session() as s:
            row = s.get(KnowledgeDocumentRow, doc.id)
            assert row is not None
            row.status, row.record_json, row.updated_at = (
                doc.status.value, doc.model_dump(mode="json"), doc.updated_at)

    def _set_status(self, *, actor: Principal, reader: Reader, document_id: str,
                    status: DocumentStatus, reason: str | None) -> KnowledgeDocument:
        doc = self.get_document(reader, document_id)
        c = self.get_collection(reader, doc.collection_id)
        if doc.status is DocumentStatus.DELETED:
            raise KnowledgeError("document was deleted")
        if status in {DocumentStatus.APPROVED, DocumentStatus.REJECTED}:
            if doc.status is not DocumentStatus.PENDING_REVIEW:
                raise KnowledgeError(f"cannot {status.value} a {doc.status.value} document")
            if c.visibility is Visibility.PRIVATE:
                if actor.id != c.owner_id:
                    raise KnowledgePermissionError("private documents: owner approval only")
            elif not _is_reviewer(actor) or actor.id == doc.owner_id:
                raise KnowledgePermissionError(
                    "approval needs a human reviewer/admin other than the uploader")
            if status is DocumentStatus.APPROVED and doc.chunk_count == 0:
                raise KnowledgeError("document has no indexed content to approve")
        elif status is DocumentStatus.REVOKED and not (
            self._can_manage(actor, c) or actor.id == doc.owner_id
        ):
            raise KnowledgePermissionError("not allowed to revoke this document")
        doc = doc.model_copy(update={
            "status": status, "status_reason": (reason or None),
            "reviewed_by": actor.id if status is not DocumentStatus.REVOKED else doc.reviewed_by,
            "updated_at": utcnow(),
        })
        self._save_doc(doc)
        self._audit_event(actor, AuditAction.KNOWLEDGE_DOCUMENT, status.value, doc.project_id,
                          doc.id, reason=reason or "")
        return doc

    def approve_document(self, *, actor: Principal, reader: Reader,
                         document_id: str) -> KnowledgeDocument:
        return self._set_status(actor=actor, reader=reader, document_id=document_id,
                                status=DocumentStatus.APPROVED, reason=None)

    def reject_document(self, *, actor: Principal, reader: Reader, document_id: str,
                        reason: str) -> KnowledgeDocument:
        return self._set_status(actor=actor, reader=reader, document_id=document_id,
                                status=DocumentStatus.REJECTED, reason=reason)

    def revoke_document(self, *, actor: Principal, reader: Reader, document_id: str,
                        reason: str) -> KnowledgeDocument:
        return self._set_status(actor=actor, reader=reader, document_id=document_id,
                                status=DocumentStatus.REVOKED, reason=reason)

    def delete_document(self, *, actor: Principal, reader: Reader, document_id: str,
                        reason: str) -> IndexJob:
        doc = self.get_document(reader, document_id)
        c = self.get_collection(reader, doc.collection_id)
        if not (self._can_manage(actor, c) or actor.id == doc.owner_id):
            raise KnowledgePermissionError("not allowed to delete this document")
        job = self._run_job(actor, document_id, JobKind.DELETE)
        self._audit_event(actor, AuditAction.KNOWLEDGE_DOCUMENT, "deleted", doc.project_id,
                          doc.id, reason=reason)
        return job

    def reindex_document(self, *, actor: Principal, reader: Reader,
                         document_id: str) -> IndexJob:
        doc = self.get_document(reader, document_id)
        c = self.get_collection(reader, doc.collection_id)
        if not (self._can_manage(actor, c) or actor.id == doc.owner_id):
            raise KnowledgePermissionError("not allowed to re-index this document")
        return self._run_job(actor, document_id, JobKind.REINDEX)

    def jobs(self, reader: Reader, document_id: str) -> list[IndexJob]:
        self.get_document(reader, document_id)
        with self._db.session() as s:
            rows = s.execute(select(KnowledgeJobRow).where(
                KnowledgeJobRow.document_id == document_id
            ).order_by(KnowledgeJobRow.created_at)).scalars().all()
        return [IndexJob.model_validate(r.record_json) for r in rows]

    # --------------------------------------------------------------- jobs
    def _run_job(self, actor: Principal, document_id: str, kind: JobKind) -> IndexJob:
        job = IndexJob(id=new_id("kjob"), document_id=document_id, kind=kind,
                       status=JobStatus.RUNNING, requested_by=actor.id, created_at=utcnow())
        with self._db.session() as s:
            s.add(KnowledgeJobRow(id=job.id, document_id=document_id,
                                  record_json=job.model_dump(mode="json"),
                                  created_at=job.created_at))
        try:
            n = self._delete(document_id) if kind is JobKind.DELETE else self._index(document_id)
            job = job.model_copy(update={"status": JobStatus.COMPLETED, "chunks": n,
                                         "finished_at": utcnow()})
        except (KnowledgeError, ParseError) as exc:
            job = job.model_copy(update={"status": JobStatus.FAILED,
                                         "error": redact_text(str(exc))[0][:500],
                                         "finished_at": utcnow()})
        with self._db.session() as s:
            row = s.get(KnowledgeJobRow, job.id)
            assert row is not None
            row.record_json = job.model_dump(mode="json")
        return job

    def _index(self, document_id: str) -> int:
        doc = self._load_doc(document_id)
        if doc.status is DocumentStatus.DELETED:
            raise KnowledgeError("document was deleted")
        with self._db.session() as s:
            blob = s.get(KnowledgeBlobRow, document_id)
            crow = s.get(KnowledgeCollectionRow, doc.collection_id)
        if blob is None or crow is None:
            raise KnowledgeError("document bytes unavailable")
        c = self._col(crow)
        if self.embedder.external and not (
            c.visibility is not Visibility.PRIVATE and c.allow_external_embedding
            and (c.project_id is None or self._external_ok(c.project_id))
        ):
            raise KnowledgeError("external embedding is not permitted for this collection")
        data = self._fernet.decrypt(blob.ciphertext)
        parsed = parse_document(data, doc.declared_format, self._ocr)
        drafts = chunk_document(parsed)
        if not drafts:
            raise KnowledgeError("no extractable text (see document limitations)")
        texts = [redact_text(d.text)[0] for d in drafts]
        vectors = self.embedder.embed(texts)
        with self._db.session() as s:
            s.execute(delete(KnowledgeChunkRow).where(KnowledgeChunkRow.document_id == doc.id))
            for i, (d, t, v) in enumerate(zip(drafts, texts, vectors, strict=True)):
                ch = KnowledgeChunk(
                    id=f"kch_{sha256_hex(f'{doc.id}:{doc.index_version + 1}:{i}'.encode())[:32]}",
                    document_id=doc.id, collection_id=doc.collection_id, ordinal=i, text=t,
                    text_sha256=sha256_hex(t.encode("utf-8")), page_start=d.page_start,
                    page_end=d.page_end, line_start=d.line_start, line_end=d.line_end,
                    section=d.section,
                )
                s.add(KnowledgeChunkRow(
                    id=ch.id, document_id=doc.id, collection_id=doc.collection_id, ordinal=i,
                    text=t, embedding_model=self.embedder.model_id, embedding=v,
                    record_json=ch.model_dump(mode="json", exclude={"text"}),
                ))
        self._save_doc(doc.model_copy(update={
            "index_version": doc.index_version + 1, "embedding_model": self.embedder.model_id,
            "chunk_count": len(drafts), "page_count": parsed.page_count,
            "limitations": tuple(parsed.limitations[:50]), "updated_at": utcnow(),
        }))
        return len(drafts)

    def _delete(self, document_id: str) -> int:
        doc = self._load_doc(document_id)
        with self._db.session() as s:
            ids = s.execute(select(KnowledgeChunkRow.id).where(
                KnowledgeChunkRow.document_id == document_id)).scalars().all()
            if ids:
                s.execute(delete(KgEdgeRow).where(KgEdgeRow.evidence_chunk_id.in_(list(ids))))
            s.execute(delete(KnowledgeChunkRow).where(
                KnowledgeChunkRow.document_id == document_id))
            s.execute(delete(KnowledgeBlobRow).where(
                KnowledgeBlobRow.document_id == document_id))
        self._save_doc(doc.model_copy(update={
            "status": DocumentStatus.DELETED, "title": "[deleted]", "chunk_count": 0,
            "metadata": DocumentMetadata(), "limitations": (), "updated_at": utcnow(),
        }))
        return len(ids)

    # ---------------------------------------------------------------- retrieval
    def _citation(self, doc: KnowledgeDocument, ch: KnowledgeChunk, text_: str,
                  terms: set[str]) -> Citation:
        quote = text_[:300]
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", text_):
            if terms & set(tokenize(sentence)):
                quote = sentence.strip()[:300]
                break
        return Citation(
            document_id=doc.id, document_title=doc.title, document_sha256=doc.sha256,
            chunk_id=ch.id, chunk_sha256=ch.text_sha256, page_start=ch.page_start,
            page_end=ch.page_end, line_start=ch.line_start, line_end=ch.line_end,
            section=ch.section, quote=quote,
        )

    def _candidates(self, collection_ids: list[str],
                    source_types: set[SourceType] | None) -> tuple[list[Any], int]:
        with self._db.session() as s:
            q = (
                select(KnowledgeChunkRow, KnowledgeDocumentRow)
                .join(KnowledgeDocumentRow,
                      KnowledgeDocumentRow.id == KnowledgeChunkRow.document_id)
                .where(KnowledgeChunkRow.collection_id.in_(collection_ids),
                       KnowledgeDocumentRow.status == DocumentStatus.APPROVED.value)
            )
            rows = s.execute(q.limit(MAX_CANDIDATES)).all()
        current, stale = [], 0
        for ch_row, doc_row in rows:
            doc = self._doc(doc_row)
            if source_types and doc.source_type not in source_types:
                continue
            if ch_row.embedding_model != self.embedder.model_id:
                stale += 1
                continue
            current.append((ch_row, doc))
        return current, stale

    def search(
        self, reader: Reader, query: str, *, top_k: int = 5,
        collection_ids: Sequence[str] | None = None,
        source_types: Iterable[SourceType] | None = None,
    ) -> SearchResult:
        query = query.strip()[:2000]
        if not query:
            raise KnowledgeError("empty query")
        top_k = max(1, min(top_k, 50))
        cols = [c for c in self.readable_collections(reader)
                if collection_ids is None or c.id in set(collection_ids)]
        if not cols:
            return SearchResult((), 0, False, 0)
        candidates, stale = self._candidates([c.id for c in cols],
                                             set(source_types) if source_types else None)
        # Never send a query to an external embedder unless every searched collection allows it.
        vector_enabled = not self.embedder.external or all(
            c.allow_external_embedding and c.visibility is not Visibility.PRIVATE
            and (c.project_id is None or self._external_ok(c.project_id)) for c in cols
        )
        qvec = self.embedder.embed([query])[0] if vector_enabled and candidates else None
        terms = set(tokenize(query))
        n = len(candidates) or 1
        df: Counter[str] = Counter()
        toks = []
        for ch_row, _ in candidates:
            t = tokenize(ch_row.text)
            toks.append(t)
            df.update(set(t) & terms)
        avg = sum(len(t) for t in toks) / n if toks else 1.0
        scored = []
        for (ch_row, doc), t in zip(candidates, toks, strict=True):
            tf = Counter(t)
            bm25 = sum(
                math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
                * tf[w] * 2.2 / (tf[w] + 1.2 * (0.25 + 0.75 * len(t) / avg))
                for w in terms if tf[w]
            )
            vec = cosine(qvec, ch_row.embedding) if qvec is not None else 0.0
            if bm25 <= 0 and vec < MIN_VECTOR:
                continue
            scored.append((ch_row, doc, vec, bm25))
        by_vec = {id(x[0]): r for r, x in enumerate(sorted(scored, key=lambda x: -x[2]))}
        by_kw = {id(x[0]): r for r, x in enumerate(sorted(scored, key=lambda x: -x[3]))}
        fused = sorted(
            scored,
            key=lambda x: -(1 / (RRF_K + by_vec[id(x[0])]) + 1 / (RRF_K + by_kw[id(x[0])])),
        )[:top_k]
        hits = []
        for ch_row, doc, vec, bm25 in fused:
            ch = KnowledgeChunk.model_validate({**ch_row.record_json, "text": ch_row.text})
            hits.append(RetrievalHit(
                citation=self._citation(doc, ch, ch_row.text, terms), text=ch_row.text,
                score=round(1 / (RRF_K + by_vec[id(ch_row)]) + 1 / (RRF_K + by_kw[id(ch_row)]),
                            6),
                vector_score=round(vec, 4), keyword_score=round(bm25, 4),
                collection_id=doc.collection_id, source_type=doc.source_type,
                suspicious_instructions=suspicious_markers(ch_row.text),
            ))
        self._audit_event(reader, AuditAction.KNOWLEDGE_RETRIEVAL, "searched",
                          next(iter(reader.project_ids), None) if reader.kind == "agent" else None,
                          sha256_hex(query.encode())[:16], hits=len(hits),
                          documents=sorted({h.citation.document_id for h in hits}))
        return SearchResult(tuple(hits), len(cols), vector_enabled, stale)

    def pg_candidate_sql(self) -> str:
        """The PostgreSQL candidate query (pgvector + full text). Unverified live here."""
        return str(text(
            "SELECT c.id FROM knowledge_chunks c JOIN knowledge_documents d "
            "ON d.id = c.document_id WHERE c.collection_id = ANY(:collections) "
            "AND d.status = 'approved' AND c.embedding_model = :model "
            "ORDER BY c.embedding <=> CAST(:query_vector AS vector) LIMIT :k "
            "UNION SELECT c.id FROM knowledge_chunks c JOIN knowledge_documents d "
            "ON d.id = c.document_id WHERE c.collection_id = ANY(:collections) "
            "AND d.status = 'approved' AND to_tsvector('english', c.text) "
            "@@ plainto_tsquery('english', :query_text) LIMIT :k"
        ))

    def validate_citation(self, reader: Reader, citation: Citation) -> tuple[bool, str]:
        with self._db.session() as s:
            ch = s.get(KnowledgeChunkRow, citation.chunk_id)
            doc_row = s.get(KnowledgeDocumentRow, citation.document_id)
        if ch is None or doc_row is None or ch.document_id != citation.document_id:
            return False, "cited chunk no longer exists"
        doc = self._doc(doc_row)
        try:
            col = self.get_collection(reader, doc.collection_id)
        except NotFoundError:
            return False, "source not accessible to this reader"
        if col.status is not CollectionStatus.ACTIVE or doc.status is not DocumentStatus.APPROVED:
            return False, f"source is not retrievable ({doc.status.value}/{col.status.value})"
        if doc.sha256 != citation.document_sha256:
            return False, "document changed since citation"
        if sha256_hex(ch.text.encode("utf-8")) != citation.chunk_sha256:
            return False, "chunk content changed since citation"
        if citation.quote and " ".join(citation.quote.split()) not in " ".join(ch.text.split()):
            return False, "quote not found in cited chunk"
        meta = KnowledgeChunk.model_validate({**ch.record_json, "text": ch.text})
        if (meta.page_start, meta.line_start) != (citation.page_start, citation.line_start):
            return False, "page/line reference does not match the chunk"
        return True, "valid"

    # ------------------------------------------------------------- agent access
    def assign_agent(self, *, actor: Principal, reader: Reader, collection_id: str,
                     agent_id: str, project_id: str) -> None:
        c = self.get_collection(reader, collection_id)
        if not self._can_manage(actor, c):
            raise KnowledgePermissionError("not allowed to assign this collection")
        if project_id not in reader.project_ids or (
            c.project_id is not None and c.project_id != project_id
        ):
            raise KnowledgePermissionError("assignment must stay within the collection project")
        with self._db.session() as s:
            row = s.execute(select(AgentKnowledgeAssignmentRow).where(
                AgentKnowledgeAssignmentRow.agent_id == agent_id,
                AgentKnowledgeAssignmentRow.collection_id == collection_id,
                AgentKnowledgeAssignmentRow.project_id == project_id,
            )).scalar_one_or_none()
            if row is None:
                s.add(AgentKnowledgeAssignmentRow(
                    id=new_id("kas"), agent_id=agent_id, collection_id=collection_id,
                    project_id=project_id, status="active", assigned_by=actor.id,
                    created_at=utcnow()))
            else:
                row.status, row.assigned_by = "active", actor.id
        self._audit_event(actor, AuditAction.KNOWLEDGE_ASSIGNMENT, "assigned", project_id,
                          collection_id, agent_id=agent_id)

    def unassign_agent(self, *, actor: Principal, reader: Reader, collection_id: str,
                       agent_id: str, project_id: str) -> None:
        c = self.get_collection(reader, collection_id)
        if not self._can_manage(actor, c):
            raise KnowledgePermissionError("not allowed to change assignments")
        with self._db.session() as s:
            for row in s.execute(select(AgentKnowledgeAssignmentRow).where(
                AgentKnowledgeAssignmentRow.agent_id == agent_id,
                AgentKnowledgeAssignmentRow.collection_id == collection_id,
                AgentKnowledgeAssignmentRow.project_id == project_id,
            )).scalars():
                row.status = "revoked"
        self._audit_event(actor, AuditAction.KNOWLEDGE_ASSIGNMENT, "unassigned", project_id,
                          collection_id, agent_id=agent_id)

    def chunk_meta(self, chunk_id: str) -> tuple[KnowledgeChunk, KnowledgeDocument] | None:
        with self._db.session() as s:
            ch = s.get(KnowledgeChunkRow, chunk_id)
            if ch is None:
                return None
            doc_row = s.get(KnowledgeDocumentRow, ch.document_id)
        if doc_row is None:
            return None
        return (KnowledgeChunk.model_validate({**ch.record_json, "text": ch.text}),
                self._doc(doc_row))

    def iter_chunks(self, document_id: str) -> list[KnowledgeChunk]:
        with self._db.session() as s:
            rows = s.execute(select(KnowledgeChunkRow).where(
                KnowledgeChunkRow.document_id == document_id
            ).order_by(KnowledgeChunkRow.ordinal)).scalars().all()
        return [KnowledgeChunk.model_validate({**r.record_json, "text": r.text}) for r in rows]

