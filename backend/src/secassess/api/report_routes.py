"""Phase 8 API: generate (approved report.docx action), list, download and validate reports."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Response

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.reporting.service import ReportError
from secassess.storage.orm import ProjectRow

DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def register_report_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    def call(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except ReportError as exc:
            msg = str(exc)
            raise HTTPException(status_code=404 if "not found" in msg else 409,
                                detail=msg) from None

    base = "/api/v1/projects/{project_id}/engagements/{engagement_id}/reports"

    @app.post(base, status_code=201)
    def generate(project_id: str, engagement_id: str,
                 user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        return dict(call(lambda: plat.reports.generate(engagement_id=engagement_id,
                                                       analyst=user.to_principal())))

    @app.get(base)
    def list_reports(project_id: str, engagement_id: str,
                     user: SessionClaims = Depends(current_user)) -> list[dict[str, Any]]:  # noqa: B008
        require_project(project_id, user)
        return plat.reports.list(project_id, engagement_id)

    @app.get("/api/v1/projects/{project_id}/reports/{report_id}/download")
    def download(project_id: str, report_id: str,
                 user: SessionClaims = Depends(current_user)) -> Response:  # noqa: B008
        require_project(project_id, user)
        data = call(lambda: plat.reports.download(project_id, report_id))
        return Response(content=data, media_type=DOCX, headers={
            "Content-Disposition": f'attachment; filename="{report_id}.docx"'})

    @app.get("/api/v1/projects/{project_id}/reports/{report_id}/validate")
    def validate(project_id: str, report_id: str,
                 user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        return dict(call(lambda: plat.reports.validate(project_id, report_id)))
