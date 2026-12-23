"""Phase 8 API: user role administration (separation of duties) and project overview.

Admins grant roles to *other* users (never themselves), every change is audited, and
tokens carry roles from login, so a changed user must sign in again.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Role
from secassess.storage.orm import ProjectRow


class RolesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[Role] = Field(min_length=1, max_length=5)


def register_admin_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    def admin(user: SessionClaims) -> None:
        if Role.ADMIN not in user.roles:
            raise HTTPException(status_code=403, detail="Admin role required")

    @app.get("/api/v1/admin/users")
    def list_users(user: SessionClaims = Depends(current_user)) -> list[dict[str, Any]]:  # noqa: B008
        admin(user)
        return [{"id": u.id, "email": u.email, "display_name": u.display_name,
                 "roles": list(u.roles)} for u in plat.users.list_all()]

    @app.post("/api/v1/admin/users/{user_id}/roles")
    def set_roles(user_id: str, body: RolesBody,
                  user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        admin(user)
        if user_id == user.user_id:
            raise HTTPException(status_code=403, detail="Admins cannot change their own roles")
        before = plat.users.get_by_id(user_id)
        if before is None:
            raise HTTPException(status_code=404, detail="User not found")
        roles = sorted(set(body.roles), key=lambda r: r.value)
        plat.audit_log.append(actor=user.to_principal(), action=AuditAction.AUTH_EVENT,
                              outcome="roles_changed", subject_id=user_id,
                              details={"before": list(before.roles),
                                       "after": [r.value for r in roles]})
        row = plat.users.set_roles(user_id, roles)
        assert row is not None
        return {"id": row.id, "roles": list(row.roles),
                "note": "The user must sign in again for new roles to apply."}

    @app.get("/api/v1/projects/{project_id}/engagements/{engagement_id}/overview")
    def overview(project_id: str, engagement_id: str,
                 user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        require_project(project_id, user)
        row = plat.engagements.get_for_project(project_id, engagement_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        obs = plat.observations.list(project_id, engagement_id=engagement_id)
        m = plat.coverage.matrix(project_id, engagement_id)
        cands = plat.findings.list_candidates(project_id, engagement_id)
        confirmed = [c for c in cands if c.state.value == "confirmed"]
        runs = plat.orchestrator.list_runs(project_id, engagement_id)
        ws = plat.workspace
        sessions = ws.list_sessions(project_id, engagement_id) if ws else []
        return {
            "engagement": {"id": row.id, "name": row.name, "environment": row.environment,
                           "status": row.status, "digest": row.pinned_digest},
            "simulated": row.environment == "isolated_lab",
            "observations": {"total": len(obs),
                             "by_scope": dict(Counter(o.scope_status.value for o in obs))},
            "evidence": len(plat.evidence_index.list(project_id, engagement_id)),
            "features": len(m.features),
            "coverage": m.summary.as_dict(),
            "candidates": dict(Counter(c.state.value for c in cands)),
            "findings": dict(Counter(str((c.finding or {}).get("body", {}).get("severity"))
                                     for c in confirmed)),
            "runs": runs[-5:],
            "sessions": [s.model_dump(mode="json") for s in sessions],
            "reports": len(plat.reports.list(project_id, engagement_id)),
        }
