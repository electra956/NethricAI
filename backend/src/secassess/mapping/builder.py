"""Deterministic application-graph builder.

Inputs: an engagement's stored recon observations, the hash-verified browser captures
they reference, and append-only analyst corrections. Output: an ``ApplicationGraph``
with stable node/edge ids (hash of project, engagement, kind, key).

Facts vs inferences:
* observed — structure directly present in observations/captures: assets, endpoints,
  methods, pages, forms, fields, navigation/redirect hops, role access (2xx under a
  role), auth requirements *demonstrated* by 401/403/redirect-to-login responses;
* inferred — feature classification, workflow grouping, auth requirements that were
  only *suggested* (resource seen solely while authenticated), endpoints known only from
  static JavaScript strings;
* analyst — corrections, applied last and never able to delete an observed fact.

Evidence whose bytes no longer match their SHA-256 is skipped and reported in
``warnings``: tampered evidence never shapes the graph.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any
from urllib.parse import urlsplit

from secassess.contracts.common import Confidence
from secassess.contracts.mapping import (
    ApplicationGraph,
    Basis,
    CorrectionKind,
    EdgeKind,
    FeatureType,
    GraphEdge,
    GraphNode,
    MappingCorrection,
    NodeKind,
    edge_id,
    node_id,
)
from secassess.contracts.recon import (
    AttrValue,
    ObservationOrigin,
    ReconModule,
    ReconObservation,
    ScopeStatus,
)

from .classify import (
    CLASSIFIER_ID,
    Classification,
    FormField,
    classify_form,
    classify_path,
    feature_key,
    feature_label,
)

BUILDER_VERSION = "1.0.0"
WORKFLOW_ID = "rule:workflow-grouping@1.0.0"
AUTH_INFER_ID = "rule:auth-requirement@1.0.0"
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,})$", re.IGNORECASE)
_LOGIN_HINT = re.compile(r"/(login|signin|sign-in|log-in|auth)(/|$|\?)", re.IGNORECASE)
_RANK = {Basis.OBSERVED: 3, Basis.ANALYST: 2, Basis.INFERRED: 1}
_CONF = {Confidence.LOW: 1, Confidence.MEDIUM: 2, Confidence.HIGH: 3}
WORKFLOW_FEATURES = frozenset(
    {FeatureType.LOGIN, FeatureType.REGISTRATION, FeatureType.PASSWORD_RESET,
     FeatureType.BUSINESS_WORKFLOW}
)
TRUST_ZONES = {
    "public": "Public (no authentication observed as required)",
    "authenticated": "Authenticated session",
    "third_party": "Third party / outside engagement scope",
    "excluded": "Excluded by engagement scope",
}
AUTH_REQUIREMENTS = {
    "none": "No authentication",
    "authenticated_session": "Authenticated session",
    "role_restricted": "Role-restricted",
}


def normalize_path(path: str) -> str:
    """Collapse object identifiers into ``{id}`` so /users/7 and /users/9 are one route."""
    segs = [("{id}" if _ID_SEGMENT.match(s) else s) for s in (path or "/").split("/")]
    out = "/".join(segs)
    return out if out.startswith("/") else "/" + out


def split_url(url: str) -> tuple[str, str] | None:
    try:
        p = urlsplit(url)
    except ValueError:
        return None
    if p.scheme not in {"http", "https"} or not p.netloc:
        return None
    return f"{p.scheme}://{p.netloc}", p.path or "/"


@dataclass
class _Node:
    kind: NodeKind
    key: str
    label: str
    basis: Basis
    confidence: Confidence
    attributes: dict[str, AttrValue] = field(default_factory=dict)
    observation_ids: set[str] = field(default_factory=set)
    evidence_ids: set[str] = field(default_factory=set)
    inferred_by: str | None = None
    rationale: str | None = None
    correction_id: str | None = None


@dataclass
class _Edge:
    kind: EdgeKind
    source: str
    target: str
    basis: Basis
    confidence: Confidence
    attributes: dict[str, AttrValue] = field(default_factory=dict)
    inferred_by: str | None = None
    rationale: str | None = None
    correction_id: str | None = None


@dataclass(frozen=True)
class Capture:
    """A verified, sanitized browser capture (see Phase 3 workspace evidence)."""

    evidence_id: str
    role: str
    login_state: str
    requests: tuple[dict[str, Any], ...]
    redirect_chain: tuple[str, ...]


def parse_capture(evidence_id: str, data: bytes) -> Capture | None:
    try:
        doc = json.loads(data.decode("utf-8"))["browser_capture"]
        return Capture(
            evidence_id=evidence_id,
            role=str(doc["role"]),
            login_state=str(doc["login_state"]),
            requests=tuple(r for r in doc["requests"] if isinstance(r, dict)),
            redirect_chain=tuple(str(u) for u in doc["navigation"]["redirect_chain"]),
        )
    except (ValueError, KeyError, TypeError):
        return None


@dataclass
class _AccessFacts:
    anon_ok: set[str] = field(default_factory=set)  # evidence ids
    anon_denied: set[str] = field(default_factory=set)
    role_ok: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    role_denied: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))


class GraphBuilder:
    def __init__(self, project_id: str, engagement_id: str) -> None:
        self.project_id = project_id
        self.engagement_id = engagement_id
        self._nodes: dict[str, _Node] = {}
        self._edges: dict[str, _Edge] = {}
        self._warnings: list[str] = []
        self._applied: list[str] = []
        self._access: dict[str, _AccessFacts] = defaultdict(_AccessFacts)  # endpoint id
        self._classified: dict[str, Classification] = {}  # element node id -> class

    # ------------------------------------------------------------------ primitives
    def nid(self, kind: NodeKind, key: str) -> str:
        return node_id(self.project_id, self.engagement_id, kind, key)

    def node(
        self,
        kind: NodeKind,
        key: str,
        label: str,
        *,
        basis: Basis = Basis.OBSERVED,
        confidence: Confidence = Confidence.MEDIUM,
        attrs: dict[str, AttrValue] | None = None,
        obs: Iterable[str] = (),
        evidence: Iterable[str] = (),
        inferred_by: str | None = None,
        rationale: str | None = None,
    ) -> str:
        i = self.nid(kind, key)
        n = self._nodes.get(i)
        if n is None:
            n = _Node(kind, key, label[:300], basis, confidence, inferred_by=inferred_by,
                      rationale=rationale)
            self._nodes[i] = n
        elif _RANK[basis] > _RANK[n.basis]:  # an observation upgrades an inference
            n.basis, n.inferred_by, n.rationale = basis, inferred_by, rationale
            n.confidence = confidence
        elif basis is n.basis and _CONF[confidence] > _CONF[n.confidence]:
            n.confidence = confidence
        for k, v in (attrs or {}).items():
            if v is not None and k not in n.attributes:
                n.attributes[k] = v
        n.observation_ids.update(obs)
        n.evidence_ids.update(evidence)
        return i

    def edge(
        self,
        kind: EdgeKind,
        source: str,
        target: str,
        *,
        basis: Basis = Basis.OBSERVED,
        confidence: Confidence = Confidence.MEDIUM,
        attrs: dict[str, AttrValue] | None = None,
        inferred_by: str | None = None,
        rationale: str | None = None,
    ) -> str:
        i = edge_id(source, kind, target)
        e = self._edges.get(i)
        if e is None:
            self._edges[i] = _Edge(kind, source, target, basis, confidence, dict(attrs or {}),
                                   inferred_by, rationale)
        elif _RANK[basis] > _RANK[e.basis]:
            e.basis, e.confidence, e.inferred_by, e.rationale = (
                basis, confidence, inferred_by, rationale)
        return i

    # ------------------------------------------------------------- structural nodes
    def _zone(self, name: str) -> str:
        return self.node(NodeKind.TRUST_BOUNDARY, name, TRUST_ZONES[name],
                         confidence=Confidence.HIGH, attrs={"zone": name})

    def _asset(self, origin: str, status: ScopeStatus, obs: str, ev: Iterable[str]) -> str:
        a = self.node(NodeKind.ASSET, origin, origin, attrs={"scope_status": status.value},
                      obs=[obs], evidence=ev)
        if status in {ScopeStatus.OUT_OF_SCOPE, ScopeStatus.BOUNDARY_DENIED,
                      ScopeStatus.INVALID}:
            self.edge(EdgeKind.IN_ZONE, a, self._zone("third_party"),
                      confidence=Confidence.HIGH,
                      attrs={"reason": "deterministic scope classification"})
        return a

    def _endpoint(
        self, url: str, o: ReconObservation, *, basis: Basis = Basis.OBSERVED,
        confidence: Confidence = Confidence.MEDIUM, rationale: str | None = None,
        inferred_by: str | None = None,
    ) -> str | None:
        parts = split_url(url)
        if parts is None:
            return None
        origin, path = parts
        asset_status = o.scope_status if o.scope_status is not ScopeStatus.EXCLUDED else (
            ScopeStatus.IN_SCOPE)
        a = self._asset(origin, asset_status, o.id, o.evidence_refs)
        route = normalize_path(path)
        e = self.node(
            NodeKind.ENDPOINT, origin + route, route, basis=basis, confidence=confidence,
            attrs={"origin": origin, "route": route, "scope_status": o.scope_status.value},
            obs=[o.id], evidence=o.evidence_refs, inferred_by=inferred_by, rationale=rationale,
        )
        raw = self._nodes[e].attributes.setdefault("observed_paths", ())
        if isinstance(raw, tuple) and path not in raw and len(raw) < 20:
            self._nodes[e].attributes["observed_paths"] = (*raw, path)
        self.edge(EdgeKind.HOSTS, a, e, basis=basis, confidence=confidence)
        if o.scope_status is ScopeStatus.EXCLUDED:
            self.edge(EdgeKind.IN_ZONE, e, self._zone("excluded"), confidence=Confidence.HIGH)
        return e

    def _method(self, endpoint: str, method: str, o: ReconObservation,
                status: AttrValue = None) -> str:
        ep = self._nodes[endpoint]
        m = self.node(NodeKind.HTTP_METHOD, f"{ep.key} {method}", f"{method} {ep.label}",
                      attrs={"method": method}, obs=[o.id], evidence=o.evidence_refs)
        if isinstance(status, int):
            seen = self._nodes[m].attributes.get("statuses", ())
            if isinstance(seen, tuple) and str(status) not in seen:
                self._nodes[m].attributes["statuses"] = tuple(sorted({*seen, str(status)}))
        self.edge(EdgeKind.HAS_METHOD, endpoint, m)
        return m

    def _page(self, url: str, o: ReconObservation, title: AttrValue = None) -> str | None:
        parts = split_url(url)
        if parts is None or o.scope_status is not ScopeStatus.IN_SCOPE:
            return None
        origin, path = parts
        p = self.node(NodeKind.PAGE, origin + path, path,
                      attrs={"title": title if isinstance(title, str) else None, "url": url},
                      obs=[o.id], evidence=o.evidence_refs)
        if isinstance(title, str) and not self._nodes[p].attributes.get("title"):
            self._nodes[p].attributes["title"] = title
        ep = self._endpoint(origin + path, o)
        if ep is not None:
            self.edge(EdgeKind.SERVED_BY, p, ep)
        return p

    # -------------------------------------------------------------- observations
    def add_observations(self, observations: Sequence[ReconObservation]) -> None:
        for o in sorted(observations, key=lambda x: (x.module.value, x.kind, x.subject)):
            a = o.attributes
            url = a.get("url")
            if o.kind == "http_response" and isinstance(url, str):
                ep = self._endpoint(url, o)
                if ep is None:
                    continue
                method = str(a.get("method") or "GET")
                self._method(ep, method, o, a.get("status"))
                ctype = str(a.get("content_type") or "")
                if a.get("resource_type") == "document" and method == "GET" and (
                    "html" in ctype or not ctype
                ) and a.get("status") not in {301, 302, 303, 307, 308}:
                    self._page(url, o, a.get("title"))
                if ctype:
                    self._nodes[ep].attributes.setdefault("content_type", ctype)
            elif o.kind == "endpoint" and isinstance(url, str):
                ep = self._endpoint(url, o)
                if ep is not None:
                    self._method(ep, str(a.get("method") or "GET"), o)
                    note = a.get("note")
                    if isinstance(note, str) and "blocked" in note:
                        self._nodes[ep].attributes["guard_blocked"] = True
            elif o.kind == "form" and isinstance(url, str):
                self._add_form(o)
            elif o.kind == "js_reference" and isinstance(url, str):
                ref = self._endpoint(
                    url, o, basis=Basis.INFERRED, confidence=Confidence.LOW,
                    inferred_by="rule:static-js-reference@1.0.0",
                    rationale="known only from a string literal in JavaScript; existence "
                    "and reachability not verified",
                )
                script = a.get("script_url")
                if ref is not None and isinstance(script, str):
                    src = self._endpoint(script, o)
                    if src is not None:
                        self.edge(EdgeKind.REFERENCES, src, ref,
                                  attrs={"resolution": a.get("resolution")})
            elif o.module is ReconModule.DOMAIN_INVENTORY and o.kind == "host":
                self.node(NodeKind.ASSET, f"host:{o.subject}", o.subject,
                          attrs={"scope_status": o.scope_status.value, "host_only": True},
                          obs=[o.id], evidence=o.evidence_refs)
            elif o.module is ReconModule.SERVICE_INVENTORY:
                self.node(NodeKind.ASSET, f"service:{o.subject}", o.subject,
                          attrs={"scope_status": o.scope_status.value,
                                 "service": a.get("service")},
                          obs=[o.id], evidence=o.evidence_refs)
            elif o.kind in {"security_header", "technology", "cookie_attributes"}:
                self._annotate_asset(o)
            elif o.module is ReconModule.PROTECTIVE_CONTROLS and isinstance(url, str):
                ep = self._endpoint(url, o)
                if ep is not None:
                    self._nodes[ep].attributes["protective_control"] = o.kind

    def _annotate_asset(self, o: ReconObservation) -> None:
        origin = o.attributes.get("origin") or o.attributes.get("page")
        parts = split_url(origin) if isinstance(origin, str) else None
        if parts is None:
            return
        a = self.node(NodeKind.ASSET, parts[0], parts[0], obs=[o.id], evidence=o.evidence_refs)
        attrs = self._nodes[a].attributes
        if o.kind == "security_header" and o.attributes.get("state") != "present":
            cur = attrs.get("missing_security_headers", ())
            h = str(o.attributes.get("header"))
            if isinstance(cur, tuple) and h not in cur:
                attrs["missing_security_headers"] = tuple(sorted({*cur, h}))
        elif o.kind == "technology":
            cur = attrs.get("technology", ())
            v = f"{o.attributes.get('indicator')}={o.attributes.get('value')}"
            if isinstance(cur, tuple) and v not in cur:
                attrs["technology"] = tuple(sorted({*cur, v}))
        elif o.kind == "cookie_attributes":
            cur = attrs.get("cookies", ())
            flags = [k for k in ("secure", "httponly") if o.attributes.get(k)]
            v = f"{o.attributes.get('cookie_name')}[{','.join(flags) or 'no-flags'}]"
            if isinstance(cur, tuple) and v not in cur:
                attrs["cookies"] = tuple(sorted({*cur, v}))

    def _add_form(self, o: ReconObservation) -> None:
        a = o.attributes
        url, page_url = str(a.get("url")), a.get("page_url")
        method = str(a.get("method") or "GET")
        page = self._page(page_url, o) if isinstance(page_url, str) else None
        names = a.get("field_names") or ()
        types = a.get("field_types") or ()
        acs = a.get("field_autocomplete") or ()
        reqs = a.get("field_required") or ()
        assert isinstance(names, tuple) and isinstance(types, tuple)
        key = f"{method} {url} @ {page_url}"
        f = self.node(
            NodeKind.FORM, key, f"{method} form → {urlsplit(url).path or '/'}",
            attrs={"method": method, "action": url, "page_url": page_url,
                   "has_password_field": bool(a.get("has_password_field"))},
            obs=[o.id], evidence=o.evidence_refs,
        )
        fields: list[FormField] = []
        for i, name in enumerate(names):
            ftype = str(types[i]) if i < len(types) else "text"
            ac = str(acs[i]) if isinstance(acs, tuple) and i < len(acs) else ""
            if ftype in {"submit", "button"}:
                continue
            fields.append(FormField(str(name), ftype, ac))
            sf = self.node(
                NodeKind.SCHEMA_FIELD, f"{key}#{name}", str(name),
                attrs={"type": ftype, "autocomplete": ac or None,
                       "required": isinstance(reqs, tuple) and i < len(reqs) and reqs[i] == "1",
                       "sensitive": ftype == "password" or "password" in ac},
                obs=[o.id], evidence=o.evidence_refs,
            )
            self.edge(EdgeKind.HAS_FIELD, f, sf)
        self._nodes[f].attributes["_fields"] = tuple(
            f"{x.name}|{x.type}|{x.autocomplete}" for x in fields)
        if page is not None:
            self.edge(EdgeKind.HAS_FORM, page, f)
        ep = self._endpoint(url, o)
        if ep is not None:
            self.edge(EdgeKind.SUBMITS_TO, f, self._method(ep, method, o))

    # ------------------------------------------------------------------ captures
    def add_captures(self, captures: Sequence[Capture]) -> None:
        for cap in captures:
            authenticated = cap.login_state == "authenticated"
            credentials_posted = False
            for r in cap.requests:
                url, method = str(r.get("url", "")), str(r.get("method", "GET"))
                status = r.get("status")
                if r.get("outcome") != "permitted" or not isinstance(status, int):
                    continue
                parts = split_url(url)
                if parts is None:
                    continue
                ep = self.nid(NodeKind.ENDPOINT, parts[0] + normalize_path(parts[1]))
                if ep not in self._nodes:
                    continue
                # Once a form is POSTed in an unauthenticated capture, later responses may
                # already be authenticated: they prove nothing about anonymous access.
                context = cap.role if authenticated else (
                    None if credentials_posted else "anonymous")
                if method == "POST" and status < 400:
                    credentials_posted = True
                if context is None:
                    continue
                location = str((r.get("response_headers") or {}).get("location", ""))
                denied = status in {401, 403} or (
                    status in {301, 302, 303, 307, 308} and bool(_LOGIN_HINT.search(location))
                    and not _LOGIN_HINT.search(parts[1] + "/"))
                facts = self._access[ep]
                if 200 <= status < 300:
                    role = self.node(NodeKind.ROLE, context, context,
                                     attrs={"anonymous": context == "anonymous"},
                                     evidence=[cap.evidence_id])
                    m = self.nid(NodeKind.HTTP_METHOD, f"{self._nodes[ep].key} {method}")
                    if m in self._nodes:
                        self.edge(EdgeKind.ACCESSED_BY, m, role,
                                  attrs={"status": status})
                    (facts.anon_ok if context == "anonymous" else facts.role_ok[context]).add(
                        cap.evidence_id)
                elif denied:
                    (facts.anon_denied if context == "anonymous"
                     else facts.role_denied[context]).add(cap.evidence_id)
            chain = [split_url(u) for u in cap.redirect_chain]
            pages = [self.nid(NodeKind.PAGE, c[0] + c[1]) for c in chain if c is not None]
            for src, dst in pairwise(pages):
                if src in self._nodes and dst in self._nodes and src != dst:
                    self.edge(EdgeKind.NAVIGATES_TO, src, dst,
                              attrs={"evidence_id": cap.evidence_id})

    def _auth_requirements(self) -> None:
        for ep, f in sorted(self._access.items()):
            ev: set[str] = set()
            if f.anon_ok:
                req, basis, conf, why = ("none", Basis.OBSERVED, Confidence.HIGH,
                                         "2xx observed without authentication")
                ev = f.anon_ok
            elif f.anon_denied:
                restricted = [r for r in f.role_denied if f.role_denied[r]] and f.role_ok
                req = "role_restricted" if restricted else "authenticated_session"
                basis, conf = Basis.OBSERVED, Confidence.HIGH
                why = "unauthenticated request refused or redirected to login"
                if restricted:
                    why += "; refused for some roles, allowed for others"
                ev = f.anon_denied
            elif f.role_ok:
                req, basis, conf = "authenticated_session", Basis.INFERRED, Confidence.LOW
                why = "only observed while authenticated; unauthenticated access not observed"
                ev = set().union(*f.role_ok.values())
            else:
                continue
            r = self.node(NodeKind.AUTH_REQUIREMENT, req, AUTH_REQUIREMENTS[req],
                          confidence=Confidence.HIGH, attrs={"requirement": req})
            self.edge(EdgeKind.REQUIRES, ep, r, basis=basis, confidence=conf,
                      attrs={"evidence_ids": tuple(sorted(ev))},
                      inferred_by=AUTH_INFER_ID if basis is Basis.INFERRED else None,
                      rationale=why)
            zone = "public" if req == "none" else "authenticated"
            self.edge(EdgeKind.IN_ZONE, ep, self._zone(zone), basis=basis, confidence=conf,
                      inferred_by=AUTH_INFER_ID if basis is Basis.INFERRED else None,
                      rationale=why)

    # ---------------------------------------------------------------- inference
    def _feature(self, c: Classification) -> str:
        return self.node(
            NodeKind.FEATURE, feature_key(c), feature_label(c.feature_type, c.resource),
            basis=Basis.INFERRED, confidence=c.confidence,
            attrs={"feature_type": c.feature_type.value, "resource": c.resource},
            inferred_by=CLASSIFIER_ID, rationale="grouping of classified pages/endpoints",
        )

    def _classify_elements(self) -> None:
        for i, n in sorted(self._nodes.items(), key=lambda kv: kv[1].key):
            if n.attributes.get("scope_status") not in (None, ScopeStatus.IN_SCOPE.value):
                continue
            c: Classification | None = None
            if n.kind is NodeKind.FORM:
                raw = n.attributes.get("_fields", ())
                fields = [FormField(*str(x).split("|", 2)) for x in raw] if isinstance(
                    raw, tuple) else []
                path = urlsplit(str(n.attributes.get("action"))).path or "/"
                c = classify_form(path, fields) or classify_path(path)
            elif n.kind is NodeKind.PAGE:
                title = n.attributes.get("title")
                c = classify_path(n.label, title=title if isinstance(title, str) else None)
            elif n.kind is NodeKind.ENDPOINT:
                ct = n.attributes.get("content_type")
                c = classify_path(n.label, content_type=ct if isinstance(ct, str) else None)
            if c is None:
                continue
            self._classified[i] = c
            self.edge(EdgeKind.BELONGS_TO, i, self._feature(c), basis=Basis.INFERRED,
                      confidence=c.confidence, inferred_by=CLASSIFIER_ID, rationale=c.rationale)

    def _workflows(self) -> None:
        nav: dict[str, list[str]] = defaultdict(list)
        for e in self._edges.values():
            if e.kind is EdgeKind.NAVIGATES_TO:
                nav[e.source].append(e.target)
        for start, c in sorted(self._classified.items(), key=lambda kv: self._nodes[kv[0]].key):
            if self._nodes[start].kind is not NodeKind.PAGE or c.feature_type not in (
                WORKFLOW_FEATURES
            ) or start not in nav:
                continue
            path = [start]
            while len(path) < 6:
                nxt = sorted(t for t in nav.get(path[-1], []) if t not in path)
                if not nxt:
                    break
                path.append(nxt[0])
            if len(path) < 2:
                continue
            labels = " → ".join(self._nodes[p].label for p in path)
            w = self.node(
                NodeKind.WORKFLOW, f"{c.feature_type.value}:{self._nodes[start].key}",
                f"{feature_label(c.feature_type, None)} flow: {labels}",
                basis=Basis.INFERRED, confidence=Confidence.MEDIUM,
                attrs={"steps": tuple(self._nodes[p].label for p in path)},
                inferred_by=WORKFLOW_ID,
                rationale="ordered chain of observed navigations from a classified entry page",
            )
            for idx, p in enumerate(path):
                self.edge(EdgeKind.STEP_OF, p, w, basis=Basis.INFERRED,
                          attrs={"step": idx + 1}, inferred_by=WORKFLOW_ID)
            self.edge(EdgeKind.PART_OF, w, self._feature(c), basis=Basis.INFERRED,
                      inferred_by=WORKFLOW_ID)

    def _evidence_nodes(self, describe: Callable[[str], dict[str, AttrValue] | None]) -> None:
        for i, n in list(self._nodes.items()):
            if n.kind in {NodeKind.EVIDENCE, NodeKind.FEATURE, NodeKind.TRUST_BOUNDARY,
                          NodeKind.AUTH_REQUIREMENT, NodeKind.WORKFLOW}:
                continue
            for ev in sorted(n.evidence_ids):
                meta = describe(ev)
                if meta is None:
                    continue
                e = self.node(NodeKind.EVIDENCE, ev, ev, confidence=Confidence.HIGH,
                              attrs=meta, evidence=[ev])
                self.edge(EdgeKind.EVIDENCED_BY, i, e)

    # --------------------------------------------------------------- corrections
    def apply_corrections(self, corrections: Sequence[MappingCorrection]) -> None:
        for c in sorted(corrections, key=lambda x: (x.created_at, x.id)):
            why = self._apply(c)
            if why is None:
                self._applied.append(c.id)
            else:
                self._warnings.append(f"correction {c.id} not applied: {why}")

    def _apply(self, c: MappingCorrection) -> str | None:
        n = self._nodes.get(c.target_id)
        if c.kind is CorrectionKind.CREATE_FEATURE:
            ftype_raw, _, label = c.value.partition(":")
            try:
                ftype = FeatureType(ftype_raw)
            except ValueError:
                return "unknown feature type"
            key = "analyst:" + re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
            i = self.node(NodeKind.FEATURE, key, label or ftype.value, basis=Basis.ANALYST,
                          confidence=Confidence.HIGH,
                          attrs={"feature_type": ftype.value, "resource": None})
            self._nodes[i].correction_id = c.id
            return None
        if c.kind is CorrectionKind.REJECT_INFERENCE:
            if n is not None:
                if n.basis is not Basis.INFERRED:
                    return "observed facts cannot be rejected"
                del self._nodes[c.target_id]
                self._edges = {k: e for k, e in self._edges.items()
                               if c.target_id not in (e.source, e.target)}
                return None
            e = self._edges.get(c.target_id)
            if e is None:
                return "target no longer in graph (stale)"
            if e.basis is not Basis.INFERRED:
                return "observed facts cannot be rejected"
            del self._edges[c.target_id]
            return None
        if n is None:
            return "target no longer in graph (stale)"
        if c.kind in {CorrectionKind.SET_FEATURE_TYPE, CorrectionKind.RENAME_FEATURE}:
            if n.kind is not NodeKind.FEATURE:
                return "target is not a feature"
            if c.kind is CorrectionKind.SET_FEATURE_TYPE:
                try:
                    ftype = FeatureType(c.value)
                except ValueError:
                    return "unknown feature type"
                n.attributes.setdefault("inferred_feature_type", n.attributes.get("feature_type"))
                n.attributes["feature_type"] = ftype.value
            else:
                n.label = c.value[:300]
            n.basis, n.correction_id, n.confidence = Basis.ANALYST, c.id, Confidence.HIGH
            return None
        if c.kind is CorrectionKind.ASSIGN_FEATURE:
            if n.kind not in {NodeKind.PAGE, NodeKind.ENDPOINT, NodeKind.FORM}:
                return "only pages, endpoints and forms can be assigned to features"
            feat = self._nodes.get(c.value)
            if feat is None or feat.kind is not NodeKind.FEATURE:
                return "feature not found"
            self._edges = {k: e for k, e in self._edges.items()
                           if not (e.kind is EdgeKind.BELONGS_TO and e.source == c.target_id)}
            i = self.edge(EdgeKind.BELONGS_TO, c.target_id, c.value, basis=Basis.ANALYST,
                          confidence=Confidence.HIGH, rationale=c.reason)
            self._edges[i].correction_id = c.id
            return None
        if c.kind is CorrectionKind.SET_AUTH_REQUIREMENT:
            if n.kind is not NodeKind.ENDPOINT:
                return "target is not an endpoint"
            if c.value not in AUTH_REQUIREMENTS:
                return "unknown auth requirement"
            current = [e for e in self._edges.values()
                       if e.kind is EdgeKind.REQUIRES and e.source == c.target_id]
            if any(e.basis is Basis.OBSERVED for e in current):
                return "conflicts with an observed requirement; record a finding instead"
            self._edges = {k: e for k, e in self._edges.items()
                           if not (e.kind in {EdgeKind.REQUIRES, EdgeKind.IN_ZONE}
                                   and e.source == c.target_id and e.basis is not Basis.OBSERVED)}
            r = self.node(NodeKind.AUTH_REQUIREMENT, c.value, AUTH_REQUIREMENTS[c.value],
                          confidence=Confidence.HIGH, attrs={"requirement": c.value})
            i = self.edge(EdgeKind.REQUIRES, c.target_id, r, basis=Basis.ANALYST,
                          confidence=Confidence.HIGH, rationale=c.reason)
            self._edges[i].correction_id = c.id
            zone = "public" if c.value == "none" else "authenticated"
            self.edge(EdgeKind.IN_ZONE, c.target_id, self._zone(zone), basis=Basis.ANALYST,
                      confidence=Confidence.HIGH, rationale=c.reason)
            return None
        return "unsupported correction"

    # --------------------------------------------------------------------- build
    def build(
        self,
        corrections: Sequence[MappingCorrection],
        describe_evidence: Callable[[str], dict[str, AttrValue] | None],
    ) -> ApplicationGraph:
        self._auth_requirements()
        self._classify_elements()
        self._workflows()
        self._evidence_nodes(describe_evidence)
        self.apply_corrections(corrections)
        # drop features left without members and not created by an analyst
        members = {e.target for e in self._edges.values()
                   if e.kind in {EdgeKind.BELONGS_TO, EdgeKind.PART_OF}}
        for i in [i for i, n in self._nodes.items()
                  if n.kind is NodeKind.FEATURE and i not in members
                  and n.basis is not Basis.ANALYST]:
            del self._nodes[i]
        self._edges = {k: e for k, e in self._edges.items()
                       if e.source in self._nodes and e.target in self._nodes}
        nodes = tuple(
            GraphNode(
                id=i, kind=n.kind, key=n.key[:2048], label=n.label or n.key[:300],
                basis=n.basis, confidence=n.confidence,
                attributes={k: v for k, v in n.attributes.items() if not k.startswith("_")},
                observation_ids=tuple(sorted(n.observation_ids)),
                evidence_ids=tuple(sorted(n.evidence_ids)),
                inferred_by=n.inferred_by, rationale=n.rationale, correction_id=n.correction_id,
            )
            for i, n in sorted(self._nodes.items(), key=lambda kv: (kv[1].kind.value, kv[1].key))
        )
        edges = tuple(
            GraphEdge(id=i, kind=e.kind, source=e.source, target=e.target, basis=e.basis,
                      confidence=e.confidence, attributes=e.attributes,
                      inferred_by=e.inferred_by, rationale=e.rationale,
                      correction_id=e.correction_id)
            for i, e in sorted(self._edges.items(), key=lambda kv: (kv[1].kind.value, kv[0]))
        )
        return ApplicationGraph(
            project_id=self.project_id, engagement_id=self.engagement_id,
            builder_version=BUILDER_VERSION, nodes=nodes, edges=edges,
            warnings=tuple(self._warnings), corrections_applied=tuple(self._applied),
        )


def captures_from(
    observations: Sequence[ReconObservation], read_verified: Callable[[str], bytes | None]
) -> tuple[list[Capture], list[str]]:
    """Load browser captures referenced by observations; skip (and report) tampered ones."""
    ids = sorted({ev for o in observations if o.origin is ObservationOrigin.BROWSER_WORKSPACE
                  for ev in o.evidence_refs})
    caps: list[Capture] = []
    warnings: list[str] = []
    for ev in ids:
        data = read_verified(ev)
        if data is None:
            warnings.append(f"evidence {ev} failed integrity verification; not used")
            continue
        cap = parse_capture(ev, data)
        if cap is not None:
            caps.append(cap)
    return caps, warnings
