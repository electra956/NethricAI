"""Phase 4: application graph — node/edge kinds, stability, facts vs inferences,
accuracy on the known fixture and a held-out corpus, analyst corrections, integrity."""

from __future__ import annotations

import json
from typing import Any

import pytest

from secassess.contracts.audit import AuditAction
from secassess.contracts.mapping import (
    Basis,
    CorrectionKind,
    EdgeKind,
    FeatureType,
    NodeKind,
)
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE
from secassess.labs.demo_fixture_truth import (
    EXPECTED_AUTH,
    EXPECTED_FEATURES,
    EXPECTED_LOGIN_FLOW,
)
from secassess.mapping.accuracy import auth_accuracy, feature_accuracy
from secassess.mapping.classify import classify_path
from secassess.mapping.service import MappingError

from .conftest import AGENT, ANALYST
from .phase4_heldout import HELD_OUT
from .phase4_support import E, P, map_fixture

HELD_OUT_FLOOR = 0.85  # measured 28/32 = 0.875 at Phase 4 (see PHASE_HANDOFF.md)


@pytest.fixture(scope="module")
def mapped() -> Any:
    return map_fixture()


def _by(g: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    nodes = {n.id: n for n in g.nodes}
    labels = {(n.kind, n.label): n for n in g.nodes}
    return nodes, labels


def test_graph_has_every_node_kind(mapped: Any) -> None:
    _, _, mapping, _ = mapped
    g = mapping.graph(P, E)
    assert {n.kind for n in g.nodes} == set(NodeKind)
    assert g.warnings == ()
    for kind in (EdgeKind.HOSTS, EdgeKind.SERVED_BY, EdgeKind.HAS_METHOD, EdgeKind.HAS_FORM,
                 EdgeKind.HAS_FIELD, EdgeKind.SUBMITS_TO, EdgeKind.NAVIGATES_TO,
                 EdgeKind.REFERENCES, EdgeKind.ACCESSED_BY, EdgeKind.REQUIRES,
                 EdgeKind.IN_ZONE, EdgeKind.BELONGS_TO, EdgeKind.STEP_OF, EdgeKind.PART_OF,
                 EdgeKind.EVIDENCED_BY):
        assert any(e.kind is kind for e in g.edges), kind


def test_build_is_deterministic_and_ids_are_stable(mapped: Any) -> None:
    _, _, mapping, _ = mapped
    a, b = mapping.graph(P, E), mapping.graph(P, E)
    assert a.digest() == b.digest()
    # A completely fresh run (new evidence ids) yields the same non-evidence node ids.
    _, _, mapping2, _ = map_fixture()
    c = mapping2.graph(P, E)
    ids = lambda g: {n.id for n in g.nodes if n.kind is not NodeKind.EVIDENCE}  # noqa: E731
    assert ids(a) == ids(c)


def test_observed_facts_are_separated_from_inferences(mapped: Any) -> None:
    _, _, mapping, _ = mapped
    g = mapping.graph(P, E)
    nodes, labels = _by(g)
    for n in g.nodes:
        if n.kind is NodeKind.FEATURE or n.kind is NodeKind.WORKFLOW:
            assert n.basis is Basis.INFERRED and n.inferred_by and n.rationale
        if n.kind in {NodeKind.PAGE, NodeKind.FORM, NodeKind.SCHEMA_FIELD, NodeKind.HTTP_METHOD}:
            assert n.basis is Basis.OBSERVED
    for e in g.edges:
        if e.kind in {EdgeKind.BELONGS_TO, EdgeKind.STEP_OF, EdgeKind.PART_OF}:
            assert e.basis is Basis.INFERRED and e.inferred_by
        if e.kind in {EdgeKind.HAS_FIELD, EdgeKind.SERVED_BY, EdgeKind.ACCESSED_BY}:
            assert e.basis is Basis.OBSERVED
    # Endpoints known only from JavaScript strings are inferences, not facts.
    gql = labels[(NodeKind.ENDPOINT, "/graphql")]
    assert gql.basis is Basis.INFERRED and "not verified" in (gql.rationale or "")
    # Auth requirements: demonstrated -> observed; only-seen-authenticated -> inferred.
    reqs = {nodes[e.source].label: e for e in g.edges if e.kind is EdgeKind.REQUIRES}
    assert reqs["/dashboard"].basis is Basis.OBSERVED  # anonymous request redirected
    assert reqs["/whoami"].basis is Basis.INFERRED and reqs["/whoami"].confidence.value == "low"


def test_fixture_mapping_accuracy(mapped: Any) -> None:
    _, _, mapping, _ = mapped
    g = mapping.graph(P, E)
    f = feature_accuracy(g, EXPECTED_FEATURES)
    assert f.errors == () and f.accuracy == 1.0, f.errors
    assert f.recall == 1.0, f.missing
    a = auth_accuracy(g, EXPECTED_AUTH)
    assert a.errors == () and a.accuracy == 1.0 and a.recall == 1.0, (a.errors, a.missing)
    flows = [n for n in g.nodes if n.kind is NodeKind.WORKFLOW]
    assert any(tuple(n.attributes["steps"]) == EXPECTED_LOGIN_FLOW for n in flows)


def test_held_out_classification_accuracy() -> None:
    correct = sum(classify_path(p).feature_type is t for p, t in HELD_OUT)
    assert correct / len(HELD_OUT) >= HELD_OUT_FLOOR, f"{correct}/{len(HELD_OUT)}"


def test_roles_trust_boundaries_and_scope(mapped: Any) -> None:
    _, _, mapping, _ = mapped
    g = mapping.graph(P, E)
    nodes, labels = _by(g)
    assert {"anonymous", "user", "admin"} <= {n.label for n in g.nodes if n.kind is NodeKind.ROLE}
    zone = {nodes[e.source].label: nodes[e.target].key for e in g.edges
            if e.kind is EdgeKind.IN_ZONE}
    assert zone["/admin"] == "excluded"
    assert zone["/login"] == "public" and zone["/profile"] == "authenticated"
    assert zone["https://telemetry.thirdparty.example"] == "third_party"
    # Excluded and out-of-scope elements are never assigned to a feature.
    member = {e.source for e in g.edges if e.kind is EdgeKind.BELONGS_TO}
    assert labels[(NodeKind.ENDPOINT, "/admin")].id not in member
    assert all(nodes[m].attributes.get("scope_status") in (None, "in_scope") for m in member)


def test_feature_tree_exposes_endpoints_roles_auth_evidence(mapped: Any) -> None:
    _, _, mapping, _ = mapped
    g = mapping.graph(P, E)
    views = {v.node.label: v for v in mapping.features(g)}
    login = views["Login"]
    assert {e.label for e in login.endpoints} == {"/login"}
    assert any(f.attributes.get("has_password_field") for f in login.forms)
    assert login.evidence_ids and login.workflows
    assert {f.label for f in login.fields} >= {"username", "password", "csrf"}
    profile = views["User profile"]
    assert {r.label for r in profile.roles} >= {"user", "admin"}
    assert any(a["requirement"] == "authenticated_session" and a["basis"] == "observed"
               for a in profile.auth)


def test_analyst_corrections_override_inferences_only() -> None:
    rig, _, mapping, _ = map_fixture()
    g = mapping.graph(P, E)
    nodes, labels = _by(g)
    feats = {n.label: n for n in g.nodes if n.kind is NodeKind.FEATURE}
    search = feats["Search"]
    mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                    kind=CorrectionKind.SET_FEATURE_TYPE, target_id=search.id,
                    value="content", reason="search is a public catalogue lookup")
    mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                    kind=CorrectionKind.RENAME_FEATURE, target_id=search.id,
                    value="Catalogue search", reason="client terminology")
    new = mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                          kind=CorrectionKind.CREATE_FEATURE, value="user_profile:Identity API",
                          reason="whoami is the identity API")
    g = mapping.graph(P, E)
    nodes, labels = _by(g)
    ident = next(n for n in g.nodes if n.correction_id == new.id)
    whoami = labels[(NodeKind.ENDPOINT, "/whoami")]
    mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                    kind=CorrectionKind.ASSIGN_FEATURE, target_id=whoami.id, value=ident.id,
                    reason="group identity endpoints")
    mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                    kind=CorrectionKind.SET_AUTH_REQUIREMENT, target_id=whoami.id,
                    value="none", reason="client confirms whoami is public")
    g = mapping.graph(P, E)
    nodes, labels = _by(g)
    s = nodes[search.id]
    assert s.basis is Basis.ANALYST and s.label == "Catalogue search"
    assert s.attributes["feature_type"] == "content"
    assert s.attributes["inferred_feature_type"] == "search"  # inference kept for audit
    belongs = [e for e in g.edges if e.kind is EdgeKind.BELONGS_TO and e.source == whoami.id]
    assert len(belongs) == 1 and belongs[0].target == ident.id
    assert belongs[0].basis is Basis.ANALYST
    req = next(e for e in g.edges if e.kind is EdgeKind.REQUIRES and e.source == whoami.id)
    assert req.basis is Basis.ANALYST and nodes[req.target].key == "none"
    assert len(g.corrections_applied) == 5 and g.warnings == ()

    # Observed facts cannot be rejected or overridden.
    dashboard = labels[(NodeKind.ENDPOINT, "/dashboard")]
    with pytest.raises(MappingError):
        mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                        kind=CorrectionKind.SET_AUTH_REQUIREMENT, target_id=dashboard.id,
                        value="none", reason="trying to override an observed fact")
    with pytest.raises(MappingError):
        mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                        kind=CorrectionKind.REJECT_INFERENCE, target_id=dashboard.id,
                        value="-", reason="observed endpoints cannot be rejected")
    # Inferences can be rejected.
    gql = labels[(NodeKind.ENDPOINT, "/graphql")]
    mapping.correct(project_id=P, engagement_id=E, analyst=ANALYST,
                    kind=CorrectionKind.REJECT_INFERENCE, target_id=gql.id, value="-",
                    reason="dead code reference")
    assert gql.id not in {n.id for n in mapping.graph(P, E).nodes}
    # Agents cannot correct; every correction is audited.
    with pytest.raises(PermissionError):
        mapping.correct(project_id=P, engagement_id=E, analyst=AGENT,
                        kind=CorrectionKind.RENAME_FEATURE, target_id=search.id,
                        value="x", reason="agent attempt")
    audited = [e for e in rig.core.audit.events() if e.action is AuditAction.MAPPING_CORRECTED]
    assert len(audited) == 6


def test_tampered_capture_is_not_used() -> None:
    rig, _, mapping, _ = map_fixture()
    g = mapping.graph(P, E)
    ev = next(n for n in g.nodes if n.kind is NodeKind.EVIDENCE
              and n.attributes.get("capability") == "mapping.browser_snapshot")
    meta = rig.core.evidence.get(P, ev.key)
    rig.core.evidence._store._tamper_for_tests(meta.artifact.storage_ref, b'{"forged": 1}')
    g2 = mapping.graph(P, E)
    assert any(ev.key in w and "integrity" in w for w in g2.warnings)


def test_graph_contains_no_secrets(mapped: Any) -> None:
    _, state, mapping, _ = mapped
    blob = json.dumps(mapping.graph(P, E).model_dump(mode="json"))
    for secret in [*state.issued_tokens, FIXTURE_USERS["demo-user"][0],
                   FIXTURE_USERS["demo-admin"][0], MFA_CODE, "fixture-csrf"]:
        assert secret not in blob


def test_feature_types_cover_catalog() -> None:
    assert {FeatureType.LOGIN, FeatureType.PASSWORD_RESET, FeatureType.USER_PROFILE,
            FeatureType.API, FeatureType.PRIVACY, FeatureType.BUSINESS_WORKFLOW} <= set(
        FeatureType)
