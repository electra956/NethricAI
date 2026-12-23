"""Phase 3 API: capability enablement, Recon Agent imports/observations, browser workspace.

Every project route resolves membership first (404 on cross-project access). Nothing
here authorizes work: imports and session opens go through the policy service and the
execution gate; the browser guard re-checks every request.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.browser.workspace import (
    BrowserActionError,
    BrowserWorkspace,
    NavigationRefusedError,
    NavigationResult,
    SessionAccessDeniedError,
    SessionDeniedError,
    SessionNotFoundError,
    SessionUnavailableError,
    WorkspaceError,
)
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Role
from secassess.contracts.recon import ObservationOrigin, ReconModule, ScopeStatus
from secassess.policy.approvals import ApprovalError
from secassess.policy.registries import RegistryError
from secassess.recon.agent import APPROVED_PASSIVE_SOURCES, IMPORTABLE_ORIGINS, ImportStatus
from secassess.recon.modules import MODULE_DESCRIPTIONS
from secassess.recon.parsers import MAX_IMPORT_BYTES, ImportFormat
from secassess.security.redaction import SecretRef
from secassess.storage.orm import ProjectRow

INTEGRITY_NOTE = (
    "SHA-256 verifies byte integrity of stored artifacts only; it does not establish "
    "correctness, completeness or exploitability."
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ReconImportRequest(_Strict):
    origin: ObservationOrigin
    source_label: str = Field(min_length=1, max_length=200)
    format: ImportFormat
    modules: list[ReconModule] = Field(min_length=1, max_length=len(ReconModule))
    content: str = Field(min_length=1, max_length=MAX_IMPORT_BYTES)


class SessionRequestBody(_Strict):
    start_url: str = Field(min_length=1, max_length=2048)
    role_label: str = Field(min_length=1, max_length=64)
    login_path: str = Field(default="/login", max_length=200)
    extra_auth_paths: list[str] = Field(default_factory=list, max_length=5)
    logout_path: str | None = Field(default="/logout", max_length=200)


class NavigateBody(_Strict):
    url: str = Field(min_length=1, max_length=2048)


class SelectorBody(_Strict):
    selector: str = Field(min_length=1, max_length=500)


class FillBody(_Strict):
    selector: str = Field(min_length=1, max_length=500)
    secret_ref_id: str | None = Field(default=None, max_length=128)
    value: str | None = Field(default=None, max_length=500)  # e.g. MFA code; never logged


class CredentialBody(_Strict):
    label: str = Field(min_length=1, max_length=200)
    value: str = Field(min_length=1, max_length=1000)


def _nav_payload(r: NavigationResult) -> dict[str, Any]:
    return {
        "session": r.session.model_dump(mode="json"),
        "navigation": r.navigation.model_dump(mode="json"),
        "requests": [q.model_dump(mode="json") for q in r.requests],
        "observation_ids": list(r.observation_ids),
        "evidence_id": r.evidence_id,
    }


def register_recon_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    core = plat.core

    def _require_engagement(project_id: str, engagement_id: str) -> None:
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")

    def _analyst(user: SessionClaims) -> None:
        if not user.to_principal().has_role(Role.ANALYST):
            raise HTTPException(status_code=403, detail="Analyst role required")

    def _workspace() -> BrowserWorkspace:
        ws = plat.workspace
        if ws is None:
            raise HTTPException(
                status_code=503,
                detail="Browser workspace unavailable: driver not configured or not enabled",
            )
        ws.sweep()
        return ws

    def _ws_call(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except SessionNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except SessionAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except NavigationRefusedError as exc:
            raise HTTPException(
                status_code=403, detail=f"navigation_refused: {exc.reason}"
            ) from None
        except SessionDeniedError as exc:
            raise HTTPException(
                status_code=409, detail=f"session_denied: {', '.join(exc.reasons)}"
            ) from None
        except SessionUnavailableError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except BrowserActionError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except WorkspaceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except (PermissionError, KeyError):
            raise HTTPException(status_code=404, detail="Secret reference not found") from None

    # ------------------------------------------------------------- admin enablement
    @app.post("/api/v1/admin/capabilities/{capability_id}/enable")
    def enable_capability(
        capability_id: str, user: SessionClaims = Depends(current_user)  # noqa: B008
    ) -> dict[str, Any]:
        admin = user.to_principal()
        if not admin.has_role(Role.ADMIN):
            raise HTTPException(status_code=403, detail="Admin role required")
        try:
            if capability_id == "mapping.browser_snapshot":
                ws = plat.ensure_workspace()
                if ws is None:
                    raise HTTPException(
                        status_code=409,
                        detail="No browser driver configured (SECASSESS_BROWSER_DRIVER)",
                    )
                core.capabilities.enable(capability_id, admin)
                ws.install(admin)
            elif capability_id == "inventory.import":
                core.capabilities.enable(capability_id, admin)
                plat.recon.install(admin)
            elif capability_id == "evidence.review":
                core.capabilities.enable(capability_id, admin)
                plat.review_waves.install(admin)
            elif capability_id == "report.docx":
                core.capabilities.enable(capability_id, admin)
                plat.reports.install(admin)
            else:
                raise HTTPException(
                    status_code=409, detail="No handler is implemented for this capability"
                )
        except RegistryError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        plat.audit_log.append(
            actor=admin,
            action=AuditAction.CAPABILITY_ENABLED,
            outcome="enabled",
            subject_id=capability_id,
            details={"workers_enabled": core.config.workers_enabled},
        )
        return {
            "capability": capability_id,
            "enabled": True,
            "workers_enabled": core.config.workers_enabled,
        }

    # ---------------------------------------------------------------------- recon
    @app.get("/api/v1/recon/modules")
    def recon_modules(user: SessionClaims = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        return {
            "modules": [
                {"id": m.value, "description": MODULE_DESCRIPTIONS[m]} for m in ReconModule
            ],
            "formats": [f.value for f in ImportFormat],
            "origins": sorted(o.value for o in IMPORTABLE_ORIGINS),
            "approved_passive_sources": [
                {"id": k, "description": v} for k, v in sorted(APPROVED_PASSIVE_SOURCES.items())
            ],
            "note": "Modules never send traffic. Discovered assets are observations, "
            "not authorized targets.",
        }

    @app.post("/api/v1/projects/{project_id}/engagements/{engagement_id}/recon/imports")
    def recon_import(
        project_id: str,
        engagement_id: str,
        body: ReconImportRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        _require_engagement(project_id, engagement_id)
        _analyst(user)
        result = plat.recon.run_import(
            engagement_id=engagement_id,
            requested_by=user.to_principal(),
            origin=body.origin,
            source_label=body.source_label,
            fmt=body.format,
            modules=body.modules,
            content=body.content.encode("utf-8"),
        )
        plat.tasks.append_event(
            project_id=project_id,
            task_id=None,
            event_type="recon.import",
            status=result.status.value,
            message=f"Recon import ({body.origin.value}/{body.source_label}): "
            f"{result.status.value}, {len(result.observation_ids)} observations.",
            actor_id=user.user_id,
            details={"engagement_id": engagement_id, "reasons": list(result.reasons)},
        )
        payload = {
            "status": result.status.value,
            "task_id": result.task_id,
            "reasons": list(result.reasons),
            "decision_id": result.decision_id,
            "evidence_id": result.evidence_id,
            "observation_ids": list(result.observation_ids),
            "counts": result.counts,
        }
        if result.status is not ImportStatus.COMPLETED:
            raise HTTPException(
                status_code=409,
                detail=f"import {result.status.value}: {', '.join(result.reasons)}",
            )
        return payload

    @app.get("/api/v1/projects/{project_id}/engagements/{engagement_id}/recon/observations")
    def list_observations(
        project_id: str,
        engagement_id: str,
        module: ReconModule | None = Query(default=None),  # noqa: B008
        scope_status: ScopeStatus | None = Query(default=None),  # noqa: B008
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        _require_engagement(project_id, engagement_id)
        return [
            o.model_dump(mode="json")
            for o in plat.observations.list(
                project_id, engagement_id=engagement_id, module=module, scope_status=scope_status
            )
        ]

    @app.get("/api/v1/projects/{project_id}/recon/observations/{observation_id}/verify")
    def verify_observation(
        project_id: str,
        observation_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        result = plat.recorder.verify(project_id, observation_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Observation not found")
        chain_problems = plat.audit_log.verify_all()
        return {
            "observation_id": observation_id,
            "ok": result.ok and not chain_problems,
            "problems": list(result.problems),
            "audit_chain_ok": not chain_problems,
            "integrity_note": INTEGRITY_NOTE,
        }

    @app.get("/api/v1/projects/{project_id}/engagements/{engagement_id}/evidence")
    def list_evidence(
        project_id: str,
        engagement_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        _require_engagement(project_id, engagement_id)
        return plat.evidence_index.list(project_id, engagement_id)

    # ----------------------------------------------------------- browser workspace
    @app.post("/api/v1/projects/{project_id}/browser/credentials", status_code=201)
    def store_role_credential(
        project_id: str,
        body: CredentialBody,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        _analyst(user)
        meta = plat.vault.put(
            project_id=project_id,
            label=body.label,
            provider="browser_test_role",
            value=body.value,
            created_by=user.user_id,
        )
        return {"ref_id": meta.ref_id, "label": meta.label, "masked_hint": meta.masked_hint}

    @app.post(
        "/api/v1/projects/{project_id}/engagements/{engagement_id}/browser/session-requests",
        status_code=201,
    )
    def request_session(
        project_id: str,
        engagement_id: str,
        body: SessionRequestBody,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        _require_engagement(project_id, engagement_id)
        ws = _workspace()
        p = _ws_call(
            lambda: ws.request_session(
                engagement_id=engagement_id,
                analyst=user.to_principal(),
                start_url=body.start_url,
                role_label=body.role_label,
                login_path=body.login_path,
                extra_auth_paths=body.extra_auth_paths,
                logout_path=body.logout_path,
            )
        )
        return {
            "request_id": p.request.request_id,
            "task_id": p.request.task_id,
            "capability": p.request.capability_id,
            "start_url": p.start_url,
            "role_label": p.role_label,
            "needs_approval": True,
        }

    @app.post("/api/v1/projects/{project_id}/browser/session-requests/{request_id}/approve")
    def approve_session(
        project_id: str,
        request_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        rec = _ws_call(lambda: ws.approve(request_id, user.to_principal(), project_id))
        return {"approval_id": rec.approval_id, "expires_at": rec.expires_at.isoformat()}

    @app.post("/api/v1/projects/{project_id}/browser/session-requests/{request_id}/open")
    def open_session(
        project_id: str,
        request_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        info = _ws_call(lambda: ws.open_session(request_id, user.to_principal(), project_id))
        return dict(info.model_dump(mode="json"))

    @app.get("/api/v1/projects/{project_id}/browser/sessions")
    def list_sessions(
        project_id: str, user: SessionClaims = Depends(current_user)  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        ws = plat.workspace
        if ws is None:
            return []
        return [i.model_dump(mode="json") for i in ws.list_sessions(project_id)]

    @app.post("/api/v1/projects/{project_id}/browser/sessions/{session_id}/navigate")
    def navigate(
        project_id: str,
        session_id: str,
        body: NavigateBody,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        r = _ws_call(
            lambda: ws.navigate(session_id, user.to_principal(), body.url, project_id=project_id)
        )
        return _nav_payload(r)

    @app.post("/api/v1/projects/{project_id}/browser/sessions/{session_id}/click")
    def click(
        project_id: str,
        session_id: str,
        body: SelectorBody,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        r = _ws_call(
            lambda: ws.click(session_id, user.to_principal(), body.selector, project_id=project_id)
        )
        return _nav_payload(r)

    @app.post("/api/v1/projects/{project_id}/browser/sessions/{session_id}/snapshot")
    def snapshot(
        project_id: str,
        session_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        r = _ws_call(lambda: ws.snapshot(session_id, user.to_principal(), project_id=project_id))
        return _nav_payload(r)

    @app.post("/api/v1/projects/{project_id}/browser/sessions/{session_id}/fill")
    def fill(
        project_id: str,
        session_id: str,
        body: FillBody,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        ref = (
            SecretRef(ref_id=body.secret_ref_id, project_id=project_id, label="browser_role")
            if body.secret_ref_id
            else None
        )
        info = _ws_call(
            lambda: ws.fill(
                session_id,
                user.to_principal(),
                body.selector,
                project_id=project_id,
                secret_ref=ref,
                value=body.value,
            )
        )
        return dict(info.model_dump(mode="json"))

    @app.post("/api/v1/projects/{project_id}/browser/sessions/{session_id}/authenticated")
    def mark_authenticated(
        project_id: str,
        session_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        info = _ws_call(
            lambda: ws.mark_authenticated(session_id, user.to_principal(), project_id=project_id)
        )
        return dict(info.model_dump(mode="json"))

    @app.post("/api/v1/projects/{project_id}/browser/sessions/{session_id}/logout")
    def logout(
        project_id: str,
        session_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        ws = _workspace()
        info = _ws_call(lambda: ws.logout(session_id, user.to_principal(), project_id=project_id))
        return dict(info.model_dump(mode="json"))
