"""Reviewed, versioned cross-run memory.

* Project-scoped: never recalled outside its project.
* Private by default: only the author recalls a PRIVATE item. PROJECT visibility needs an
  independent reviewer (not the author).
* Written only by humans: agents cannot create or approve memory, so nothing accumulates
  automatically. Content that looks like attack payloads or evasion methods is refused.
* Tied to a source run (engagement, optional task) and evidence that must still verify.
* Revocable and versioned: a new version supersedes the old one and needs review again.
* Historical findings are hypotheses: confirming one in a later run needs *current*
  evidence from that run, and final confirmation remains an independent finding review.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import select

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, utcnow
from secassess.contracts.knowledge import (
    MemoryItem,
    MemoryKind,
    MemoryStatus,
    MemoryVisibility,
)
from secassess.contracts.observation import SourceKind, SourceRef, UntrustedContent
from secassess.evidence.integrity import EvidenceRecorder
from secassess.security.redaction import redact_text
from secassess.storage.db import Database
from secassess.storage.orm import MemoryItemRow

EVIDENCE_REQUIRED = frozenset({MemoryKind.HISTORICAL_FINDING, MemoryKind.OBSERVATION_SUMMARY,
                               MemoryKind.FALSE_POSITIVE_NOTE})

# Refused content: memory must never become a payload or evasion library.
_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sql_injection_payload", re.compile(
        r"('|\")\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bunion\s+(all\s+)?select\b"
        r"|;\s*drop\s+table\b|\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", re.I)),
    ("script_payload", re.compile(
        r"<\s*script\b|\bon(error|load|mouseover)\s*=|javascript\s*:|<\s*svg[^>]*\bon\w+", re.I)),
    ("traversal_payload", re.compile(r"(\.\./){2,}|%2e%2e(%2f|/)|\.\.%2f", re.I)),
    ("command_payload", re.compile(
        r"[;|&]\s*(cat|curl|wget|nc|bash|sh|powershell)\b|\$\([^)]*\)|`[^`]+`", re.I)),
    ("template_payload", re.compile(r"\$\{\s*jndi:|\{\{.*?\}\}|\{%.*?%\}", re.I | re.S)),
    ("evasion_method", re.compile(
        r"\b(bypass|evade|evasion|circumvent|defeat|avoid)\w*\b.{0,40}"
        r"\b(waf|ids|ips|edr|antivirus|av|rate[- ]?limit\w*|detection|captcha|lockout)\b",
        re.I | re.S)),
    ("encoded_blob", re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
)


class MemoryRuleError(ValueError):
    pass


class MemoryPermissionError(PermissionError):
    pass


def forbidden_content(text: str) -> tuple[str, ...]:
    return tuple(name for name, p in _FORBIDDEN if p.search(text))


@dataclass(frozen=True)
class Recalled:
    item: MemoryItem
    content: UntrustedContent
    requires_current_evidence: bool
    evidence_ok: bool


@dataclass(frozen=True)
class Revalidation:
    memory_id: str
    engagement_id: str
    evidence_ids: tuple[str, ...]
    state: str  # "current_evidence_attached" — confirmation still needs independent review
    attached_by: str


class MemoryService:
    def __init__(self, *, db: Database, evidence: EvidenceRecorder, audit: AuditSink) -> None:
        self._db = db
        self._evidence = evidence
        self._audit = audit

    # ----------------------------------------------------------------- storage
    def _save(self, m: MemoryItem, *, new: bool) -> None:
        with self._db.session() as s:
            if new:
                s.add(MemoryItemRow(id=m.id, lineage_id=m.lineage_id, project_id=m.project_id,
                                    status=m.status.value, author_id=m.author_id,
                                    record_json=m.model_dump(mode="json"),
                                    created_at=m.created_at))
            else:
                row = s.get(MemoryItemRow, m.id)
                assert row is not None
                row.status, row.record_json = m.status.value, m.model_dump(mode="json")

    def _get(self, project_id: str, memory_id: str) -> MemoryItem:
        with self._db.session() as s:
            row = s.get(MemoryItemRow, memory_id)
        if row is None or row.project_id != project_id:
            raise LookupError("memory item not found")
        return MemoryItem.model_validate(row.record_json)

    def _visible(self, m: MemoryItem, user: Principal) -> bool:
        return m.author_id == user.id or m.visibility is MemoryVisibility.PROJECT

    def get(self, project_id: str, memory_id: str, user: Principal) -> MemoryItem:
        m = self._get(project_id, memory_id)
        if not self._visible(m, user):
            raise LookupError("memory item not found")
        return m

    def _audit_m(self, actor: Principal, m: MemoryItem, outcome: str, **details: object) -> None:
        self._audit.append(actor=actor, action=AuditAction.MEMORY, outcome=outcome,
                           project_id=m.project_id, engagement_id=m.source_engagement_id,
                           subject_id=m.id, details={"kind": m.kind.value,
                                                     "version": m.version, **details})

    # ---------------------------------------------------------------- creation
    def _check_evidence(self, project_id: str, engagement_id: str,
                        evidence_ids: Sequence[str]) -> None:
        for ev in evidence_ids:
            meta = self._evidence.get(project_id, ev)
            if meta is None or meta.engagement_id != engagement_id:
                raise MemoryRuleError(f"evidence {ev} not found in the source engagement")
            if self._evidence.read_verified(project_id, ev) is None:
                raise MemoryRuleError(f"evidence {ev} failed integrity verification")

    def propose(
        self, *, author: Principal, project_id: str, kind: MemoryKind, title: str, body: str,
        source_engagement_id: str, evidence_ids: Sequence[str] = (),
        source_run_id: str | None = None,
        visibility: MemoryVisibility = MemoryVisibility.PRIVATE,
        lineage_id: str | None = None, version: int = 1,
    ) -> MemoryItem:
        if author.kind is not PrincipalKind.HUMAN:
            raise MemoryPermissionError("memory is written by humans only (no auto-accumulation)")
        bad = forbidden_content(f"{title}\n{body}")
        if bad:
            self._audit.append(actor=author, action=AuditAction.MEMORY, outcome="refused",
                               project_id=project_id, details={"reasons": list(bad)})
            raise MemoryRuleError(f"memory refused: looks like {', '.join(bad)}")
        if kind in EVIDENCE_REQUIRED and not evidence_ids:
            raise MemoryRuleError(f"{kind.value} memory must cite evidence from its source run")
        self._check_evidence(project_id, source_engagement_id, evidence_ids)
        m = MemoryItem(
            id=new_id("mem"), lineage_id=lineage_id or new_id("mln"), version=version,
            project_id=project_id, kind=kind, title=redact_text(title)[0],
            body=redact_text(body)[0], visibility=visibility, status=MemoryStatus.PROPOSED,
            author_id=author.id, source_engagement_id=source_engagement_id,
            source_run_id=source_run_id, evidence_ids=tuple(sorted(set(evidence_ids))),
            created_at=utcnow(),
        )
        self._save(m, new=True)
        self._audit_m(author, m, "proposed", visibility=visibility.value)
        return m

    def review(self, *, project_id: str, memory_id: str, reviewer: Principal,
               approve: bool, reason: str | None = None) -> MemoryItem:
        m = self._get(project_id, memory_id)
        if m.status is not MemoryStatus.PROPOSED:
            raise MemoryRuleError("only proposed memory can be reviewed")
        if reviewer.kind is not PrincipalKind.HUMAN:
            raise MemoryPermissionError("agents cannot review memory")
        if m.visibility is MemoryVisibility.PRIVATE:
            if reviewer.id != m.author_id:
                raise LookupError("memory item not found")  # private: invisible to others
        elif reviewer.id == m.author_id or not (
            reviewer.has_role(Role.REVIEWER) or reviewer.has_role(Role.ADMIN)
        ):
            raise MemoryPermissionError("project memory needs an independent reviewer")
        if approve:
            self._check_evidence(m.project_id, m.source_engagement_id, m.evidence_ids)
        m = m.model_copy(update={
            "status": MemoryStatus.APPROVED if approve else MemoryStatus.REVOKED,
            "reviewed_by": reviewer.id, "status_reason": reason})
        self._save(m, new=False)
        if approve:  # supersede earlier approved versions of the same lineage
            for old in self.versions(project_id, m.lineage_id, reviewer, include_private=True):
                if old.id != m.id and old.status is MemoryStatus.APPROVED:
                    self._save(old.model_copy(update={"status": MemoryStatus.SUPERSEDED}),
                               new=False)
        self._audit_m(reviewer, m, m.status.value)
        return m

    def new_version(self, *, project_id: str, memory_id: str, author: Principal, body: str,
                    title: str | None = None, visibility: MemoryVisibility | None = None,
                    evidence_ids: Sequence[str] | None = None) -> MemoryItem:
        prev = self.get(project_id, memory_id, author)
        latest = max(self.versions(project_id, prev.lineage_id, author, include_private=True),
                     key=lambda x: x.version)
        return self.propose(
            author=author, project_id=project_id, kind=prev.kind, title=title or prev.title,
            body=body, source_engagement_id=prev.source_engagement_id,
            evidence_ids=prev.evidence_ids if evidence_ids is None else evidence_ids,
            source_run_id=prev.source_run_id, visibility=visibility or prev.visibility,
            lineage_id=prev.lineage_id, version=latest.version + 1,
        )

    def revoke(self, *, project_id: str, memory_id: str, actor: Principal,
               reason: str) -> MemoryItem:
        m = self.get(project_id, memory_id, actor)
        if actor.kind is not PrincipalKind.HUMAN or not (
            actor.id == m.author_id or actor.has_role(Role.REVIEWER) or actor.has_role(Role.ADMIN)
        ):
            raise MemoryPermissionError("not allowed to revoke this memory")
        m = m.model_copy(update={"status": MemoryStatus.REVOKED, "status_reason": reason})
        self._save(m, new=False)
        self._audit_m(actor, m, "revoked", reason=reason)
        return m

    # ------------------------------------------------------------------ reading
    def versions(self, project_id: str, lineage_id: str, user: Principal, *,
                 include_private: bool = False) -> list[MemoryItem]:
        with self._db.session() as s:
            rows = s.execute(select(MemoryItemRow).where(
                MemoryItemRow.project_id == project_id, MemoryItemRow.lineage_id == lineage_id
            )).scalars().all()
        items = [MemoryItem.model_validate(r.record_json) for r in rows]
        if not include_private:
            items = [m for m in items if self._visible(m, user)]
        return sorted(items, key=lambda m: m.version)

    def list_items(self, project_id: str, user: Principal) -> list[MemoryItem]:
        with self._db.session() as s:
            rows = s.execute(select(MemoryItemRow).where(
                MemoryItemRow.project_id == project_id)).scalars().all()
        items = [MemoryItem.model_validate(r.record_json) for r in rows]
        return sorted((m for m in items if self._visible(m, user)),
                      key=lambda m: (m.lineage_id, m.version))

    def recall(self, project_id: str, user: Principal,
               kinds: Sequence[MemoryKind] | None = None) -> list[Recalled]:
        """Approved, visible, current memory for this project only — as untrusted data."""
        out: list[Recalled] = []
        for m in self.list_items(project_id, user):
            if m.status is not MemoryStatus.APPROVED or (kinds and m.kind not in kinds):
                continue
            ok = all(self._evidence.read_verified(project_id, ev) is not None
                     for ev in m.evidence_ids)
            text = f"[memory {m.id} v{m.version} from engagement {m.source_engagement_id}]\n"
            text += f"{m.title}\n{m.body}"
            out.append(Recalled(
                item=m, content=UntrustedContent.of(text), evidence_ok=ok,
                requires_current_evidence=m.kind is MemoryKind.HISTORICAL_FINDING,
            ))
        return out

    def source_ref(self, m: MemoryItem) -> SourceRef:
        return SourceRef(kind=SourceKind.RETRIEVED_KNOWLEDGE, uri=f"memory://{m.project_id}/{m.id}")

    def attach_current_evidence(
        self, *, project_id: str, memory_id: str, engagement_id: str,
        evidence_ids: Sequence[str], actor: Principal,
    ) -> Revalidation:
        """A recalled historical finding can move towards confirmation only with evidence
        captured in the *current* engagement. It is never confirmed here."""
        m = self.get(project_id, memory_id, actor)
        if m.kind is not MemoryKind.HISTORICAL_FINDING or m.status is not MemoryStatus.APPROVED:
            raise MemoryRuleError("only approved historical findings can be revalidated")
        if actor.kind is not PrincipalKind.HUMAN or not actor.has_role(Role.ANALYST):
            raise MemoryPermissionError("revalidation is analyst-led")
        if engagement_id == m.source_engagement_id:
            raise MemoryRuleError("current evidence must come from a later engagement/run")
        if not evidence_ids:
            raise MemoryRuleError("historical findings require current evidence")
        self._check_evidence(project_id, engagement_id, evidence_ids)
        self._audit.append(actor=actor, action=AuditAction.MEMORY,
                           outcome="current_evidence_attached", project_id=project_id,
                           engagement_id=engagement_id, subject_id=m.id,
                           details={"evidence_ids": list(evidence_ids)})
        return Revalidation(m.id, engagement_id, tuple(evidence_ids),
                            "current_evidence_attached", actor.id)
