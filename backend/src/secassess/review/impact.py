"""Evidence-based impact analysis over the application graph.

Only observed facts are used: roles that were *seen* accessing a feature (2xx under that
role), data categories present in the feature's form schemas, and workflows that contain
the feature's pages. Reachability is "observed" only when access was observed. Nothing
here infers compromise, chains or unobserved paths; unknowns are listed as assumptions.
"""

from __future__ import annotations

from collections.abc import Iterable

from secassess.contracts.assessment import ImpactAssessment
from secassess.contracts.mapping import ApplicationGraph, EdgeKind, NodeKind

_DATA_FIELDS = {
    "credentials": ("password", "passwd", "otp", "code", "token", "secret"),
    "contact_data": ("email", "phone", "mobile"),
    "personal_data": ("name", "address", "dob", "birth", "ssn", "national"),
    "payment_data": ("card", "iban", "account_number", "cvv"),
    "files": ("file", "upload", "attachment"),
}


def analyze(graph: ApplicationGraph, feature_ids: Iterable[str]) -> ImpactAssessment:
    feats = set(feature_ids)
    nodes = {n.id: n for n in graph.nodes}
    members = {e.source for e in graph.edges
               if e.kind is EdgeKind.BELONGS_TO and e.target in feats}
    methods = {e.target for e in graph.edges
               if e.kind is EdgeKind.HAS_METHOD and e.source in members}
    roles: set[str] = set()
    anonymous = False
    for e in graph.edges:
        if e.kind is EdgeKind.ACCESSED_BY and e.source in methods:
            role = nodes[e.target]
            if role.attributes.get("anonymous"):
                anonymous = True
            else:
                roles.add(role.label)
    forms = {m for m in members if nodes[m].kind is NodeKind.FORM}
    data: set[str] = set()
    for e in graph.edges:
        if e.kind is EdgeKind.HAS_FIELD and e.source in forms:
            f = nodes[e.target]
            text = f"{f.label} {f.attributes.get('type')} {f.attributes.get('autocomplete')}"
            for cat, words in _DATA_FIELDS.items():
                if any(w in text.lower() for w in words):
                    data.add(cat)
    workflows = {nodes[e.target].label for e in graph.edges
                 if e.kind is EdgeKind.STEP_OF and e.source in members}
    workflows |= {nodes[e.source].label for e in graph.edges
                  if e.kind is EdgeKind.PART_OF and e.target in feats}
    observed = bool(roles) or anonymous
    assumptions = []
    if not observed:
        assumptions.append("reachability not established from evidence")
    if not data:
        assumptions.append("no data categories observed in form schemas")
    return ImpactAssessment(
        roles=tuple(sorted(roles)), data_categories=tuple(sorted(data)),
        workflows=tuple(sorted(workflows)),
        reachability="observed" if observed else "not_established",
        unauthenticated_reachable=anonymous, assumptions=tuple(assumptions),
    )


def max_supported_severity(impact: ImpactAssessment) -> str:
    """Severity ceiling the evidence can support (reviewers may go lower, never higher)."""
    sensitive = {"credentials", "personal_data", "payment_data"} & set(impact.data_categories)
    if impact.reachability == "observed" and impact.unauthenticated_reachable and sensitive:
        return "high"
    if impact.reachability == "observed" and (sensitive or impact.roles):
        return "medium"
    return "medium" if sensitive else "low"
