"""Phase 4 API: application graph, feature tree, analyst corrections, test-case catalog
and coverage. All project routes are membership-checked (404 across projects); writes
require a human analyst (approval transitions require an action approver)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.contracts.common import Role
from secassess.contracts.mapping import (
    FEATURE_CATEGORY,
    CorrectionKind,
    CoverageState,
    FeatureType,
    GraphNode,
)
from secassess.coverage.catalog_loader import baseline_catalog, get_case
from secassess.coverage.service import (
    CoverageError,
    CoverageMatrix,
    CoveragePermissionError,
    FeatureCoverage,
    item_dict,
)
from secassess.knowledge.hub import Reader
from secassess.mapping.service import MappingError
from secassess.storage.orm import ProjectRow

GRAPH_NOTE = (
    "basis=observed: derived from stored observations/verified captures; basis=inferred: "
    "rule-based classification or grouping (not a fact); basis=analyst: a recorded "
    "analyst correction."
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CorrectionBody(_Strict):
    kind: CorrectionKind
    target_id: str = Field(default="-", min_length=1, max_length=128)
    value: str = Field(default="-", min_length=1, max_length=300)
    reason: str = Field(min_length=3, max_length=1000)


class CoverageBody(_Strict):
    state: CoverageState
    reason: str | None = Field(default=None, max_length=1000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


def _brief(n: GraphNode) -> dict[str, Any]:
    return {"id": n.id, "kind": n.kind.value, "label": n.label, "basis": n.basis.value,
            "confidence": n.confidence.value, "attributes": n.attributes,
            "evidence_ids": list(n.evidence_ids), "rationale": n.rationale,
            "inferred_by": n.inferred_by, "correction_id": n.correction_id}


def _feature_payload(fc: FeatureCoverage, *, detail: bool) -> dict[str, Any]:
    v = fc.view
    out: dict[str, Any] = {
        "id": v.node.id, "label": v.node.label, "category": v.category,
        "feature_type": v.feature_type.value, "basis": v.node.basis.value,
        "confidence": v.node.confidence.value, "coverage_state": fc.rollup.value,
        "coverage": fc.summary.as_dict(),
        "counts": {"pages": len(v.pages), "endpoints": len(v.endpoints),
                   "forms": len(v.forms), "roles": len(v.roles),
                   "evidence": len(v.evidence_ids)},
    }
    if detail:
        out.update(
            pages=[{**_brief(n), "link_basis": v.member_bases.get(n.id)} for n in v.pages],
            endpoints=[{**_brief(n), "link_basis": v.member_bases.get(n.id)}
                       for n in v.endpoints],
            methods=[_brief(n) for n in v.methods],
            forms=[{**_brief(n), "link_basis": v.member_bases.get(n.id)} for n in v.forms],
            fields=[_brief(n) for n in v.fields],
            workflows=[_brief(n) for n in v.workflows],
            roles=[_brief(n) for n in v.roles],
            auth_requirements=v.auth,
            evidence_ids=v.evidence_ids,
            test_cases=[item_dict(i) for i in fc.items],
        )
    return out


def _tree(m: CoverageMatrix) -> list[dict[str, Any]]:
    cats: dict[str, list[dict[str, Any]]] = {}
    for fc in m.features:
        cats.setdefault(fc.view.category, []).append(_feature_payload(fc, detail=False))
    order = list(dict.fromkeys(FEATURE_CATEGORY.values()))
    return [{"category": c, "features": cats[c]} for c in order if c in cats]


def register_mapping_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    def _eng(project_id: str, engagement_id: str, user: SessionClaims) -> None:
        require_project(project_id, user)
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")

    base = "/api/v1/projects/{project_id}/engagements/{engagement_id}"

    @app.get("/api/v1/testcases")
    def list_test_cases(user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        c = baseline_catalog()
        return {
            "catalog_id": c.catalog_id, "version": c.version, "reviewed_by": c.reviewed_by,
            "reference_note": c.reference_note,
            "note": "Review objectives only. No payloads or automated exploit steps.",
            "test_cases": [t.model_dump(mode="json") | {"digest": t.digest()}
                           for t in c.test_cases],
        }

    @app.get("/api/v1/testcases/{test_case_id}")
    def get_test_case(
        test_case_id: str, user: SessionClaims = Depends(current_user)  # noqa: B008
    ) -> dict[str, Any]:
        t = get_case(baseline_catalog(), test_case_id)
        if t is None:
            raise HTTPException(status_code=404, detail="Test case not found")
        return t.model_dump(mode="json") | {"digest": t.digest()}

    @app.get(base + "/mapping/graph")
    def get_graph(
        project_id: str, engagement_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        _eng(project_id, engagement_id, user)
        g = plat.mapping.graph(project_id, engagement_id)
        return g.model_dump(mode="json") | {"digest": g.digest(), "basis_note": GRAPH_NOTE}

    @app.get(base + "/mapping/features")
    def feature_tree(
        project_id: str, engagement_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        _eng(project_id, engagement_id, user)
        m = plat.coverage.matrix(project_id, engagement_id)
        return {"categories": _tree(m), "coverage": m.summary.as_dict(),
                "warnings": list(m.graph.warnings), "basis_note": GRAPH_NOTE,
                "feature_types": [f.value for f in FeatureType]}

    @app.get(base + "/mapping/features/{feature_id}")
    def feature_detail(
        project_id: str, engagement_id: str, feature_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        _eng(project_id, engagement_id, user)
        m = plat.coverage.matrix(project_id, engagement_id)
        fc = next((f for f in m.features if f.view.node.id == feature_id), None)
        if fc is None:
            raise HTTPException(status_code=404, detail="Feature not found")
        payload = _feature_payload(fc, detail=True)
        # Source-grounded references, filtered by what *this* user may read (Phase 5).
        rows = plat.projects.list_for_user(user.user_id,
                                           is_global_admin=Role.ADMIN in user.roles)
        reader = Reader.human(user.user_id, [r.id for r in rows])
        for t in payload["test_cases"]:
            t["references"] = [r.as_dict() for r in plat.grounding.references(
                reader, t["test_case_id"], limit=3)]
        return payload

    @app.get(base + "/mapping/corrections")
    def list_corrections(
        project_id: str, engagement_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        _eng(project_id, engagement_id, user)
        return [c.model_dump(mode="json")
                for c in plat.mapping.corrections(project_id, engagement_id)]

    @app.post(base + "/mapping/corrections", status_code=201)
    def add_correction(
        project_id: str, engagement_id: str, body: CorrectionBody,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        _eng(project_id, engagement_id, user)
        try:
            c = plat.mapping.correct(
                project_id=project_id, engagement_id=engagement_id,
                analyst=user.to_principal(), kind=body.kind, target_id=body.target_id,
                value=body.value, reason=body.reason,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except MappingError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        return c.model_dump(mode="json")

    @app.get(base + "/coverage")
    def coverage_matrix(
        project_id: str, engagement_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        _eng(project_id, engagement_id, user)
        m = plat.coverage.matrix(project_id, engagement_id)
        return {
            "catalog_version": baseline_catalog().version,
            "summary": m.summary.as_dict(),
            "by_objective_area": {a: s.as_dict() for a, s in m.by_area.items()},
            "features": [
                {"id": f.view.node.id, "label": f.view.node.label,
                 "category": f.view.category, "coverage_state": f.rollup.value,
                 "summary": f.summary.as_dict(),
                 "items": [item_dict(i) for i in f.items]}
                for f in m.features
            ],
            "orphaned_records": [r.model_dump(mode="json") for r in m.orphans],
        }

    @app.post(base + "/coverage/{feature_id}/{test_case_id}")
    def set_coverage(
        project_id: str, engagement_id: str, feature_id: str, test_case_id: str,
        body: CoverageBody, user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        _eng(project_id, engagement_id, user)
        try:
            r = plat.coverage.update(
                project_id=project_id, engagement_id=engagement_id, feature_id=feature_id,
                test_case_id=test_case_id, new_state=body.state, actor=user.to_principal(),
                reason=body.reason, evidence_ids=tuple(body.evidence_ids),
            )
        except CoveragePermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except CoverageError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        return r.model_dump(mode="json")

    @app.get(base + "/coverage/{feature_id}/{test_case_id}/history")
    def coverage_history(
        project_id: str, engagement_id: str, feature_id: str, test_case_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        _eng(project_id, engagement_id, user)
        return [r.model_dump(mode="json") for r in plat.coverage.history(
            project_id, engagement_id, feature_id, test_case_id)]
