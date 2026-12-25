"""Phase 7 API: specialist review waves, candidate findings, independent audit, review.

Waves run as the approved ``evidence.review`` capability. Audit decisions require a human
reviewer (or an independent audit agent, not exposed here) who is not the originating
agent; final review requires a different human reviewer with a severity justification.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.contracts.assessment import AuditVerdict, SpecialistDomain
from secassess.contracts.finding import Severity
from secassess.review.findings import (
    AuditUnavailableError,
    CandidateView,
    FindingError,
    FindingPermissionError,
)
from secassess.review.waves import WaveBudget
from secassess.storage.orm import ProjectRow


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class WaveBody(_Strict):
    domains: list[SpecialistDomain] | None = None
    max_parallel: int = Field(default=4, ge=1, le=8)
    task_timeout_s: float = Field(default=10.0, gt=0, le=120)
    # Phase 11.1: model-assisted reviews can need more wall time than the 60 s default.
    max_seconds: float = Field(default=60.0, gt=0, le=900)
    max_candidates: int = Field(default=100, ge=0, le=500)


class AuditBody(_Strict):
    verdict: AuditVerdict
    rationale: str = Field(min_length=5, max_length=2000)


class ReviewBody(_Strict):
    accept: bool
    severity: Severity
    severity_justification: str = Field(min_length=1, max_length=2000)
    rationale: str = Field(min_length=1, max_length=4000)


def _view(v: CandidateView) -> dict[str, Any]:
    return {"candidate": v.candidate.model_dump(mode="json"), "state": v.state.value,
            "digest": v.digest,
            "verification": v.verification.model_dump(mode="json") if v.verification else None,
            "audit": v.audit.model_dump(mode="json") if v.audit else None,
            "finding": v.finding,
            "integrity_note": "SHA-256 checks byte integrity only, not correctness or "
                              "exploitability."}


def register_review_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    base = "/api/v1/projects/{project_id}/engagements/{engagement_id}"

    def eng(project_id: str, engagement_id: str, user: SessionClaims) -> None:
        require_project(project_id, user)
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")

    def call(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except (FindingPermissionError, PermissionError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except AuditUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        except FindingError as exc:
            msg = str(exc)
            raise HTTPException(status_code=404 if "not found" in msg else 409,
                                detail=msg) from None

    @app.post(base + "/reviews/waves")
    def run_wave(project_id: str, engagement_id: str, body: WaveBody,
                 user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        eng(project_id, engagement_id, user)
        out = call(lambda: plat.review_waves.run(
            engagement_id=engagement_id, analyst=user.to_principal(), domains=body.domains,
            budget=WaveBudget(max_parallel=body.max_parallel,
                              task_timeout_s=body.task_timeout_s,
                              max_seconds=body.max_seconds,
                              max_candidates=body.max_candidates)))
        if out.get("status") == "denied":
            raise HTTPException(status_code=409,
                                detail="review wave denied: " + ", ".join(out["reasons"]))
        return dict(out)

    @app.get(base + "/findings")
    def list_findings(project_id: str, engagement_id: str,
                      user: SessionClaims = Depends(current_user)) -> list[dict[str, Any]]:  # noqa: B008
        eng(project_id, engagement_id, user)
        return [_view(v) for v in plat.findings.list_candidates(project_id, engagement_id)]

    @app.get("/api/v1/projects/{project_id}/findings/{candidate_id}")
    def get_finding(project_id: str, candidate_id: str,
                    user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        return _view(call(lambda: plat.findings.get(project_id, candidate_id)))

    @app.post("/api/v1/projects/{project_id}/findings/{candidate_id}/audit")
    def audit(project_id: str, candidate_id: str, body: AuditBody,
              user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        d = call(lambda: plat.findings.audit_decision(
            project_id, candidate_id, user.to_principal(), body.verdict, body.rationale))
        return dict(d.model_dump(mode="json"))

    @app.post("/api/v1/projects/{project_id}/findings/{candidate_id}/review")
    def review(project_id: str, candidate_id: str, body: ReviewBody,
               user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        return _view(call(lambda: plat.findings.review(
            project_id, candidate_id, user.to_principal(), accept=body.accept,
            severity=body.severity, severity_justification=body.severity_justification,
            rationale=body.rationale)))
