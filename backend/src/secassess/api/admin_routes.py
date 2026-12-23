"""Admin API: users and roles (Phase 8), account lifecycle, kill switch, metrics (Phase 9).

Admins manage *other* users (never themselves) and every change is audited. Effective
roles are token ∩ stored roles, so revocations apply immediately. Registration is closed
after the bootstrap admin, so administrators create accounts here.
"""

from __future__ import annotations

import hmac
from collections import Counter
from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from secassess.api.auth import SessionClaims, hash_password
from secassess.api.platform import Platform
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Role
from secassess.storage.orm import ProjectRow


class RolesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[Role] = Field(min_length=1, max_length=5)


class CreateUserBody(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    email: str = Field(min_length=3, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=200)
    roles: list[Role] = Field(min_length=1, max_length=5)


class ActiveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool


class KillBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=5, max_length=500)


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

    def audit_user(user: SessionClaims, outcome: str, subject: str,
                   details: dict[str, Any]) -> None:
        plat.audit_log.append(actor=user.to_principal(), action=AuditAction.AUTH_EVENT,
                              outcome=outcome, subject_id=subject, details=details)

    @app.post("/api/v1/admin/users", status_code=201)
    def create_user(body: CreateUserBody,
                    user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        admin(user)
        if plat.users.get_by_email(body.email) is not None:
            raise HTTPException(status_code=409, detail="An account with this email already exists")
        roles = sorted(set(body.roles), key=lambda r: r.value)
        row = plat.users.create(email=body.email, display_name=body.display_name,
                                password_hash=hash_password(body.password), roles=roles)
        audit_user(user, "user_created", row.id,
                   {"email": row.email, "roles": [r.value for r in roles]})
        return {"id": row.id, "email": row.email, "roles": list(row.roles)}

    @app.post("/api/v1/admin/users/{user_id}/active")
    def set_active(user_id: str, body: ActiveBody,
                   user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        admin(user)
        if user_id == user.user_id:
            raise HTTPException(status_code=403, detail="Admins cannot deactivate themselves")
        row = plat.users.set_active(user_id, body.active)
        if row is None:
            raise HTTPException(status_code=404, detail="User not found")
        audit_user(user, "user_activated" if body.active else "user_deactivated", user_id, {})
        return {"id": row.id, "active": row.is_active}

    @app.post("/api/v1/admin/users/{user_id}/revoke-sessions")
    def revoke_sessions(user_id: str,
                        user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        admin(user)
        if plat.users.revoke_sessions(user_id) is None:
            raise HTTPException(status_code=404, detail="User not found")
        audit_user(user, "sessions_revoked", user_id, {})
        return {"id": user_id, "sessions_revoked": True}

    @app.post("/api/v1/admin/kill-switch")
    def engage_kill_switch(body: KillBody,
                           user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        """Stop all execution now. One-way in a running process; it survives restarts and is
        released only by an operator offline (`scripts/ops.py kill-switch-release`)."""
        admin(user)
        plat.audit_log.append(actor=user.to_principal(), action=AuditAction.KILL_SWITCH,
                              outcome="engaged", details={"reason": body.reason})
        plat.core.cancellation.kill_all()
        return {"kill_switch": True}

    @app.get("/metrics", include_in_schema=False)
    def metrics_endpoint(request: Request) -> PlainTextResponse:
        token = plat.deployment.metrics_token
        supplied = request.headers.get("Authorization", "")
        if not token or not hmac.compare_digest(supplied, f"Bearer {token}"):
            raise HTTPException(status_code=404, detail="Not found")
        m = request.app.state.metrics
        return PlainTextResponse(m.render({
            "kill_switch_engaged": float(plat.core.cancellation.killed),
            "workers_enabled": float(plat.core.config.workers_enabled),
            "audit_events_total": float(plat.audit_log.count()),
        }), media_type="text/plain; version=0.0.4")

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
