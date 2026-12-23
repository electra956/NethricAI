"""Mapping service: build the graph for an engagement, record analyst corrections, and
derive the readable feature tree."""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Protocol

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, utcnow
from secassess.contracts.mapping import (
    FEATURE_CATEGORY,
    ApplicationGraph,
    Basis,
    CorrectionKind,
    EdgeKind,
    FeatureType,
    GraphNode,
    MappingCorrection,
    NodeKind,
)
from secassess.contracts.recon import AttrValue
from secassess.evidence.integrity import EvidenceRecorder
from secassess.recon.store import ObservationStore

from .builder import AUTH_REQUIREMENTS, GraphBuilder, captures_from


class MappingError(ValueError):
    pass


class CorrectionStore(Protocol):
    def add(self, c: MappingCorrection) -> None: ...

    def list(self, project_id: str, engagement_id: str) -> list[MappingCorrection]: ...


class InMemoryCorrectionStore:
    def __init__(self) -> None:
        self._items: list[MappingCorrection] = []
        self._lock = threading.Lock()

    def add(self, c: MappingCorrection) -> None:
        with self._lock:
            self._items.append(c)

    def list(self, project_id: str, engagement_id: str) -> list[MappingCorrection]:
        with self._lock:
            return [c for c in self._items
                    if c.project_id == project_id and c.engagement_id == engagement_id]


@dataclass
class FeatureView:
    node: GraphNode
    category: str
    feature_type: FeatureType
    pages: list[GraphNode] = field(default_factory=list)
    endpoints: list[GraphNode] = field(default_factory=list)
    methods: list[GraphNode] = field(default_factory=list)
    forms: list[GraphNode] = field(default_factory=list)
    fields: list[GraphNode] = field(default_factory=list)
    workflows: list[GraphNode] = field(default_factory=list)
    roles: list[GraphNode] = field(default_factory=list)
    auth: list[dict[str, Any]] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    member_bases: dict[str, str] = field(default_factory=dict)  # node id -> basis of link


class MappingService:
    def __init__(
        self,
        *,
        observations: ObservationStore,
        evidence: EvidenceRecorder,
        corrections: CorrectionStore,
        audit: AuditSink,
    ) -> None:
        self._observations = observations
        self._evidence = evidence
        self._corrections = corrections
        self._audit = audit

    def _describe(self, project_id: str) -> Any:
        def describe(evidence_id: str) -> dict[str, AttrValue] | None:
            ev = self._evidence.get(project_id, evidence_id)
            if ev is None:
                return None
            return {
                "sha256": ev.artifact.sha256,
                "summary": ev.summary[:300],
                "capability": ev.provenance.capability_id,
                "media_type": ev.artifact.media_type,
            }

        return describe

    def graph(self, project_id: str, engagement_id: str) -> ApplicationGraph:
        obs = self._observations.list(project_id, engagement_id=engagement_id)
        caps, warnings = captures_from(
            obs, lambda ev: self._evidence.read_verified(project_id, ev)
        )
        b = GraphBuilder(project_id, engagement_id)
        b.add_observations(obs)
        b.add_captures(caps)
        g = b.build(self._corrections.list(project_id, engagement_id),
                    self._describe(project_id))
        if warnings:
            g = g.model_copy(update={"warnings": (*warnings, *g.warnings)})
        return g

    def corrections(self, project_id: str, engagement_id: str) -> list[MappingCorrection]:
        return self._corrections.list(project_id, engagement_id)

    def correct(
        self,
        *,
        project_id: str,
        engagement_id: str,
        analyst: Principal,
        kind: CorrectionKind,
        target_id: str = "-",
        value: str,
        reason: str,
    ) -> MappingCorrection:
        if analyst.kind is not PrincipalKind.HUMAN or not analyst.has_role(Role.ANALYST):
            raise PermissionError("only human analysts can correct classifications")
        g = self.graph(project_id, engagement_id)
        nodes = {n.id: n for n in g.nodes}
        edges = {e.id: e for e in g.edges}
        target = nodes.get(target_id)
        # Validate against the current graph so corrections are meaningful when recorded.
        if kind is CorrectionKind.CREATE_FEATURE:
            ftype, _, label = value.partition(":")
            if ftype not in {f.value for f in FeatureType} or not label.strip():
                raise MappingError("value must be '<feature_type>:<label>'")
            target_id = "-"
        elif kind is CorrectionKind.REJECT_INFERENCE:
            item = nodes.get(target_id) or edges.get(target_id)
            if item is None:
                raise MappingError("target not found")
            if item.basis is not Basis.INFERRED:
                raise MappingError("only inferences can be rejected; observed facts stand")
            value = "-"
        elif target is None:
            raise MappingError("target not found")
        elif kind in {CorrectionKind.SET_FEATURE_TYPE, CorrectionKind.RENAME_FEATURE}:
            if target.kind is not NodeKind.FEATURE:
                raise MappingError("target is not a feature")
            if kind is CorrectionKind.SET_FEATURE_TYPE and value not in {
                f.value for f in FeatureType
            }:
                raise MappingError("unknown feature type")
        elif kind is CorrectionKind.ASSIGN_FEATURE:
            if target.kind not in {NodeKind.PAGE, NodeKind.ENDPOINT, NodeKind.FORM}:
                raise MappingError("only pages, endpoints and forms can be assigned")
            feat = nodes.get(value)
            if feat is None or feat.kind is not NodeKind.FEATURE:
                raise MappingError("feature not found")
        elif kind is CorrectionKind.SET_AUTH_REQUIREMENT:
            if target.kind is not NodeKind.ENDPOINT or value not in AUTH_REQUIREMENTS:
                raise MappingError("target must be an endpoint and value a known requirement")
            if any(e.kind is EdgeKind.REQUIRES and e.source == target_id
                   and e.basis is Basis.OBSERVED for e in g.edges):
                raise MappingError("an observed requirement exists; it cannot be overridden")
        c = MappingCorrection(
            id=new_id("cor"), project_id=project_id, engagement_id=engagement_id, kind=kind,
            target_id=target_id, value=value, reason=reason, analyst_id=analyst.id,
            created_at=utcnow(),
        )
        self._corrections.add(c)
        self._audit.append(
            actor=analyst, action=AuditAction.MAPPING_CORRECTED, outcome=kind.value,
            project_id=project_id, engagement_id=engagement_id, subject_id=c.id,
            details={"target_id": target_id, "value": value, "reason": reason},
        )
        return c

    # ------------------------------------------------------------------ features
    def features(self, g: ApplicationGraph) -> list[FeatureView]:
        nodes = {n.id: n for n in g.nodes}
        out_edges: dict[str, list[Any]] = defaultdict(list)
        in_edges: dict[str, list[Any]] = defaultdict(list)
        for e in g.edges:
            out_edges[e.source].append(e)
            in_edges[e.target].append(e)
        views: list[FeatureView] = []
        for f in (n for n in g.nodes if n.kind is NodeKind.FEATURE):
            ftype = FeatureType(str(f.attributes.get("feature_type", "other")))
            v = FeatureView(f, FEATURE_CATEGORY[ftype], ftype)
            members = [e for e in in_edges[f.id] if e.kind is EdgeKind.BELONGS_TO]
            for e in members:
                m = nodes[e.source]
                v.member_bases[m.id] = e.basis.value
                {NodeKind.PAGE: v.pages, NodeKind.ENDPOINT: v.endpoints,
                 NodeKind.FORM: v.forms}[m.kind].append(m)
            v.workflows = [nodes[e.source] for e in in_edges[f.id] if e.kind is EdgeKind.PART_OF]
            for form in v.forms:
                v.fields += [nodes[e.target] for e in out_edges[form.id]
                             if e.kind is EdgeKind.HAS_FIELD]
            role_ids: set[str] = set()
            for ep in v.endpoints:
                for e in out_edges[ep.id]:
                    if e.kind is EdgeKind.HAS_METHOD:
                        m = nodes[e.target]
                        v.methods.append(m)
                        role_ids |= {x.target for x in out_edges[m.id]
                                     if x.kind is EdgeKind.ACCESSED_BY}
                    elif e.kind is EdgeKind.REQUIRES:
                        v.auth.append({
                            "endpoint_id": ep.id, "endpoint": ep.label,
                            "requirement": nodes[e.target].attributes.get("requirement"),
                            "basis": e.basis.value, "confidence": e.confidence.value,
                            "rationale": e.rationale,
                        })
            v.roles = sorted((nodes[r] for r in role_ids), key=lambda n: n.label)
            ev: set[str] = set()
            for m in (*v.pages, *v.endpoints, *v.forms, *v.methods):
                ev |= set(m.evidence_ids)
            v.evidence_ids = sorted(ev)
            for lst in (v.pages, v.endpoints, v.forms, v.methods, v.fields):
                lst.sort(key=lambda n: n.label)
            views.append(v)
        return sorted(views, key=lambda v: (v.category, v.node.label))
