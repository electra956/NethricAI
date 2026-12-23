"""Phase 6 API: start, inspect, approve/reject follow-ups, resume and cancel orchestrator runs.

Runs execute synchronously until they finish or reach a human approval interrupt. Approval
endpoints record signed human approvals; the policy service decides; the model decides
nothing. Cross-project access returns 404.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.contracts.orchestrator import InventorySource, RunBudget
from secassess.orchestrator.engine import OrchestratorError, OrchestratorPermissionError
from secassess.policy.approvals import ApprovalError
from secassess.storage.orm import ProjectRow


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class StartRunBody(_Strict):
    sources: list[InventorySource] = Field(min_length=1, max_length=20)
    budget: RunBudget = RunBudget()


class RequestBody(_Strict):
    request_id: str = Field(min_length=1, max_length=128)


class RejectBody(_Strict):
    request_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=3, max_length=300)


def register_orchestrator_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    orch = plat.orchestrator
    base = "/api/v1/projects/{project_id}"

    def call(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except (OrchestratorPermissionError, ApprovalError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except OrchestratorError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    def own_run(project_id: str, run_id: str, user: SessionClaims) -> None:
        require_project(project_id, user)
        if orch.run_project(run_id) != project_id:
            raise HTTPException(status_code=404, detail="Run not found")

    @app.post(base + "/engagements/{engagement_id}/orchestrator/runs", status_code=201)
    def start_run(project_id: str, engagement_id: str, body: StartRunBody,
                  user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        return dict(call(lambda: orch.start(engagement_id=engagement_id,
                                            analyst=user.to_principal(),
                                            sources=body.sources, budget=body.budget)))

    @app.get(base + "/engagements/{engagement_id}/orchestrator/runs")
    def list_runs(project_id: str, engagement_id: str,
                  user: SessionClaims = Depends(current_user)) -> list[dict[str, Any]]:  # noqa: B008
        require_project(project_id, user)
        return orch.list_runs(project_id, engagement_id)

    @app.get(base + "/orchestrator/runs/{run_id}")
    def get_run(project_id: str, run_id: str,
                user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        own_run(project_id, run_id, user)
        return dict(call(lambda: orch.view(run_id)))

    @app.post(base + "/orchestrator/runs/{run_id}/approve")
    def approve(project_id: str, run_id: str, body: RequestBody,
                user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        own_run(project_id, run_id, user)
        rec = call(lambda: orch.approve(run_id, body.request_id, user.to_principal()))
        return {"approval_id": rec.approval_id, "expires_at": rec.expires_at.isoformat()}

    @app.post(base + "/orchestrator/runs/{run_id}/reject")
    def reject(project_id: str, run_id: str, body: RejectBody,
               user: SessionClaims = Depends(current_user)) -> dict[str, str]:  # noqa: B008
        own_run(project_id, run_id, user)
        call(lambda: orch.reject(run_id, body.request_id, user.to_principal(), body.reason))
        return {"status": "rejected"}

    @app.post(base + "/orchestrator/runs/{run_id}/resume")
    def resume(project_id: str, run_id: str,
               user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        own_run(project_id, run_id, user)
        return dict(call(lambda: orch.resume(run_id, user.to_principal())))

    @app.post(base + "/orchestrator/runs/{run_id}/cancel")
    def cancel(project_id: str, run_id: str,
               user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        own_run(project_id, run_id, user)
        return dict(call(lambda: orch.cancel(run_id, user.to_principal())))
