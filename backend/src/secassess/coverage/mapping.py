"""Feature-to-test-case mapping: which review objectives apply to which mapped feature.

Applicability is deterministic. A case maps to a feature when the feature type matches;
it is ``conditional`` when a stated prerequisite (password field, >=2 roles, object
identifiers, a state-changing method) was not observed. Mapping never decides "not
applicable" on its own: that is an analyst coverage decision with a recorded reason.
"""

from __future__ import annotations

from dataclasses import dataclass

from secassess.contracts.mapping import (
    Applicable,
    ApplicationGraph,
    FeatureType,
    NodeKind,
    TestCase,
    TestCaseCatalog,
)
from secassess.mapping.service import FeatureView

_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class FeatureFacts:
    feature_id: str
    feature_type: FeatureType
    has_password_field: bool
    roles: int  # distinct non-anonymous roles observed anywhere in the engagement
    has_object_identifier: bool
    has_state_changing_method: bool


@dataclass(frozen=True)
class MappedPair:
    feature_id: str
    test_case: TestCase
    applicability: Applicable
    unmet: tuple[str, ...]


def facts_for(view: FeatureView, graph: ApplicationGraph) -> FeatureFacts:
    roles = {n.label for n in graph.nodes
             if n.kind is NodeKind.ROLE and not n.attributes.get("anonymous")}
    ident = any("{id}" in e.label for e in view.endpoints)
    return FeatureFacts(
        feature_id=view.node.id,
        feature_type=view.feature_type,
        has_password_field=any(f.attributes.get("has_password_field") for f in view.forms),
        roles=len(roles),
        has_object_identifier=ident,
        has_state_changing_method=any(
            str(m.attributes.get("method")) in _STATE_CHANGING for m in view.methods
        ),
    )


def map_feature(facts: FeatureFacts, catalog: TestCaseCatalog) -> list[MappedPair]:
    out: list[MappedPair] = []
    for tc in catalog.test_cases:
        a = tc.applicability
        if facts.feature_type not in a.feature_types:
            continue
        unmet: list[str] = []
        if a.requires_password_field and not facts.has_password_field:
            unmet.append("no password field observed")
        if facts.roles < a.requires_min_roles:
            unmet.append(f"needs {a.requires_min_roles} test roles; {facts.roles} observed")
        if a.requires_object_identifier and not facts.has_object_identifier:
            unmet.append("no object identifier observed in endpoints")
        if a.requires_state_changing_method and not facts.has_state_changing_method:
            unmet.append("no state-changing method observed")
        out.append(MappedPair(
            facts.feature_id, tc,
            Applicable.CONDITIONAL if unmet else Applicable.APPLICABLE, tuple(unmet),
        ))
    return out
