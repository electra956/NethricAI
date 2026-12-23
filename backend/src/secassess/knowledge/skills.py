"""Candidate skill updates from knowledge, always as reviewable drafts.

* A descriptive ``agent_skill`` document can be proposed as a new *draft* skill version.
* An existing skill can get a new draft version carrying source-grounded references.
Both go through the Phase 2 registry (draft → human review). Drafts never grant authority
(``grants_authority=False``, no referenced capabilities) and the reviewer must not be the
proposer (enforced in ``RegistryService.review_version`` for knowledge-derived entries).
"""

from __future__ import annotations

import re
from typing import Any

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal
from secassess.contracts.knowledge import DocumentStatus, SourceType
from secassess.registries.service import RegistryService

from .hub import KnowledgeError, KnowledgeHub, Reader
from .injection import suspicious_markers


def _bump(versions: list[str]) -> str:
    if not versions:
        return "1.0.0"
    major, minor, patch = max(tuple(int(x) for x in v.split(".")) for v in versions)
    return f"{major}.{minor}.{patch + 1}"


class SkillProposalService:
    def __init__(self, *, hub: KnowledgeHub, registries: RegistryService,
                 audit: AuditSink) -> None:
        self._hub = hub
        self._registries = registries
        self._audit = audit

    def _versions(self, entry_id: str) -> list[str]:
        try:
            return [str(v["version"]) for v in self._registries.get_entry_versions(
                "skill", entry_id)]
        except KeyError:
            return []

    def propose_from_document(self, *, actor: Principal, reader: Reader,
                              document_id: str) -> dict[str, Any]:
        doc = self._hub.get_document(reader, document_id)
        if doc.source_type is not SourceType.AGENT_SKILL:
            raise KnowledgeError("only agent_skill documents can become skill proposals")
        if doc.status is not DocumentStatus.APPROVED:
            raise KnowledgeError("the source document must be approved first")
        chunks = self._hub.iter_chunks(doc.id)
        body = "\n\n".join(c.text for c in chunks)
        entry_id = re.sub(r"[^a-z0-9]+", "-", doc.title.lower()).strip("-")[:60] or "skill"
        refs = [{"document_id": doc.id, "chunk_id": c.id, "chunk_sha256": c.text_sha256,
                 "locator": c.section or (f"lines {c.line_start}-{c.line_end}"
                                          if c.line_start else f"p. {c.page_start}")}
                for c in chunks[:20]]
        entry = self._registries.create_version(
            actor=actor, kind="skill", entry_id=entry_id, version=_bump(self._versions(entry_id)),
            name=doc.title, description=f"Candidate skill derived from knowledge document "
            f"{doc.id}. Descriptive only.", content_text=body,
            metadata={"derived_from_knowledge": True, "source_document_id": doc.id,
                      "source_document_sha256": doc.sha256, "source_references": refs,
                      "suspicious_instructions": list(suspicious_markers(body)),
                      "referenced_capabilities": []},
        )
        self._audit.append(actor=actor, action=AuditAction.SKILL_PROPOSAL, outcome="proposed",
                           project_id=doc.project_id, subject_id=f"skill:{entry_id}",
                           details={"version": entry["version"], "document_id": doc.id})
        return entry

    def ground_skill(self, *, actor: Principal, reader: Reader, entry_id: str,
                     top_k: int = 5) -> dict[str, Any]:
        versions = self._registries.get_entry_versions("skill", entry_id)
        if not versions:
            raise KnowledgeError("skill not found")
        latest = max(versions, key=lambda v: tuple(int(x) for x in str(v["version"]).split(".")))
        query = f"{latest['name']} {latest['description']}"
        hits = self._hub.search(reader, query, top_k=top_k).hits
        refs = [{"document_id": h.citation.document_id, "chunk_id": h.citation.chunk_id,
                 "chunk_sha256": h.citation.chunk_sha256, "locator": h.citation.locator,
                 "quote": h.citation.quote} for h in hits]
        meta = dict(latest.get("metadata") or {})
        meta.update({"derived_from_knowledge": True, "source_references": refs,
                     "grounded_from_version": latest["version"]})
        entry = self._registries.create_version(
            actor=actor, kind="skill", entry_id=entry_id,
            version=_bump([str(v["version"]) for v in versions]), name=str(latest["name"]),
            description=str(latest["description"]), content_text=str(latest["content_text"]),
            metadata=meta,
        )
        self._audit.append(actor=actor, action=AuditAction.SKILL_PROPOSAL, outcome="grounded",
                           subject_id=f"skill:{entry_id}",
                           details={"version": entry["version"], "references": len(refs)})
        return entry
