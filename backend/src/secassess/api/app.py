"""FastAPI application for secassess Phase 2.

Preserves Phase 1's GET /health and GET /api/v1/policy/status safety reporting
while adding authenticated, project-isolated management APIs for:
- Projects & memberships
- New Assessment wizard (strict scope, URL, network boundary, budget validation)
- Provider-agnostic Model Gateway & encrypted secret configuration
- Versioned Prompt, Skill, Tool & Agent registries (with RBAC enforcement)
- Backend-driven task/status events (REST + Server-Sent Events)
- Durable hash-chained audit trail with verification endpoint

Workers and active validation remain disabled in Phase 2.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.dependencies.utils import get_parameterless_sub_dependant
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.routing import APIRoute
from pydantic import ValidationError

from secassess import POLICY_VERSION, __version__
from secassess.api.admin_routes import register_admin_routes
from secassess.api.auth import (
    SESSION_COOKIE_NAME,
    SessionClaims,
    hash_password,
    verify_password,
)
from secassess.api.intelligence_routes import register_intelligence_routes
from secassess.api.knowledge_routes import register_knowledge_routes
from secassess.api.mapping_routes import register_mapping_routes
from secassess.api.metrics import Metrics
from secassess.api.orchestrator_routes import register_orchestrator_routes
from secassess.api.platform import Platform, build_platform
from secassess.api.recon_routes import register_recon_routes
from secassess.api.report_routes import register_report_routes
from secassess.api.review_routes import register_review_routes
from secassess.api.schemas import (
    AddProjectMemberRequest,
    AuthResponse,
    CreateAssessmentRequest,
    CreateModelConfigRequest,
    CreateProjectRequest,
    CreateRegistryEntryRequest,
    LoginRequest,
    ModelConfigResponse,
    ProjectResponse,
    RegisterRequest,
    UpdateEngagementStatusRequest,
    UpdateModelConfigRequest,
    UpdateProjectRequest,
    UserResponse,
)
from secassess.api.workflow_routes import register_workflow_routes
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, utcnow
from secassess.contracts.engagement import (
    ApprovedEngagement,
    DataHandling,
    EngagementScope,
    EngagementStatus,
    ExecutionBudget,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.task import TaskStatus
from secassess.intelligence.schemas import ModelSettings
from secassess.models.types import PROVIDER_SPECS, ProviderKind
from secassess.policy.scope import TargetError, check_network_boundary, parse_target
from secassess.registries.service import RegistryAccessError
from secassess.security.redaction import redact_text, redact_value
from secassess.storage.orm import EngagementRow, ModelConfigRow, ProjectRow, UserRow
from secassess.wiring import Core

_CATEGORY_TO_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "inventory": ("inventory.import",),
    "analyst_mapping": ("mapping.http_fetch", "mapping.browser_snapshot"),
    "evidence_review": ("evidence.review",),
    "reporting": ("report.docx",),
}


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    norm = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return norm.isoformat()


def _user_response(row: UserRow) -> UserResponse:
    return UserResponse(
        id=row.id,
        email=row.email,
        display_name=row.display_name,
        roles=list(row.roles),
        created_at=_iso(row.created_at) or "",
    )


def _error_payload(code: str, message: str, details: Any = None) -> dict[str, Any]:
    safe_msg, _ = redact_text(message)
    body: dict[str, Any] = {"code": code, "message": safe_msg}
    if details is not None:
        body["details"] = redact_value(details)
    return {"error": body}


def _parse_scope_target(raw_url: str, *, kind: TargetKind, include_subdomains: bool) -> ScopeTarget:
    parsed = parse_target(raw_url)
    return ScopeTarget(
        kind=kind,
        scheme=parsed.scheme,
        host=parsed.host,
        port=parsed.port if (raw_url.count(":") >= 2) else None,
        path_prefix=parsed.path or "/",
        include_subdomains=include_subdomains,
    )


def _serialize_engagement(row: EngagementRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "version": row.version,
        "project_id": row.project_id,
        "name": row.name,
        "target_url": row.target_url,
        "authorization_reference": row.authorization_reference,
        "environment": row.environment,
        "scope": row.scope_json,
        "allowed_capabilities": row.allowed_capabilities_json,
        "extra_approval_capabilities": row.extra_approval_capabilities_json,
        "task_categories": row.task_categories_json,
        "budget": row.budget_json,
        "data_handling": row.data_handling_json,
        "window_start": _iso(row.window_start),
        "window_end": _iso(row.window_end),
        "approved_by": row.approved_by,
        "approved_at": _iso(row.approved_at),
        "pinned_digest": row.pinned_digest,
        "digest_note": "SHA-256 verifies byte integrity only, not authorization validity.",
        "status": row.status,
    }


def _serialize_model_config(row: ModelConfigRow, plat: Platform) -> ModelConfigResponse:
    provider = ProviderKind(row.provider)
    spec = PROVIDER_SPECS[provider]
    hint: str | None = None
    if row.secret_ref_id:
        meta = plat.vault.metadata(row.secret_ref_id, project_id=row.project_id)
        hint = meta.masked_hint if meta is not None else "••••"
    limits = ModelSettings.from_json(row.settings_json)
    return ModelConfigResponse(
        id=row.id,
        project_id=row.project_id,
        provider=row.provider,
        model_name=row.model_name,
        display_name=row.display_name,
        base_url=row.base_url,
        api_version=row.api_version,
        external=spec.external,
        secret_configured=row.secret_ref_id is not None,
        secret_masked_hint=hint,
        is_default=row.is_default,
        enabled=row.enabled,
        last_tested_at=_iso(row.last_tested_at),
        last_test_status=row.last_test_status,
        last_test_latency_ms=row.last_test_latency_ms,
        last_test_error=row.last_test_error,
        last_test_preview=row.last_test_preview,
        max_output_tokens=limits.max_output_tokens,
        timeout_seconds=limits.timeout_seconds,
        token_budget=limits.token_budget,
        tokens_used=plat.llm_calls.tokens(project_id=row.project_id, config_id=row.id),
        created_at=_iso(row.created_at) or "",
        updated_at=_iso(row.updated_at) or "",
    )


def _limits_json(current: dict[str, Any] | None, max_output_tokens: int | None,
                 timeout_seconds: float | None, token_budget: int | None, *,
                 clear_budget: bool) -> dict[str, Any]:
    """Merge Phase 11.1 call limits into a config's settings_json (validated)."""
    data = dict(current or {})
    if max_output_tokens is not None:
        data["max_output_tokens"] = max_output_tokens
    if timeout_seconds is not None:
        data["timeout_seconds"] = timeout_seconds
    if clear_budget:
        data.pop("token_budget", None)
    elif token_budget is not None:
        data["token_budget"] = token_budget
    ModelSettings.model_validate({k: v for k, v in data.items() if k in ModelSettings.model_fields})
    return data


def _project_response(row: ProjectRow, plat: Platform) -> ProjectResponse:
    return ProjectResponse(
        id=row.id,
        name=row.name,
        description=row.description,
        owner_id=row.owner_id,
        classification=row.classification,
        namespace=row.namespace,
        external_processing_allowed=row.external_processing_allowed,
        engagement_count=len(plat.engagements.list_for_project(row.id)),
        model_count=len(plat.models.list_for_project(row.id)),
        created_at=_iso(row.created_at) or "",
        updated_at=_iso(row.updated_at) or "",
    )


def create_app(core: Core | None = None, platform: Platform | None = None) -> FastAPI:
    if platform is None and core is not None:
        # Phase 1 read-only mode (used by Phase 1 tests asserting GET-only surface).
        return _create_phase1_readonly_app(core)

    plat = platform if platform is not None else build_platform()
    active_core = plat.core
    app = FastAPI(title="secassess", version=__version__)

    settings = plat.deployment
    origins = list(settings.cors_origins)
    metrics = Metrics()
    app.state.metrics = metrics

    @app.middleware("http")
    async def _security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        metrics.observe_request(request.url.path, response.status_code)
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        if settings.hsts:
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    # -------------------------------------------------------- error handlers
    @app.exception_handler(HTTPException)
    async def _http_exc(_req: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(f"http_{exc.status_code}", detail),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exc(_req: Request, exc: RequestValidationError) -> JSONResponse:
        safe_errors = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": redact_text(str(err.get("msg", "")))[0],
                "type": str(err.get("type", "")),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=_error_payload("validation_error", "Invalid request payload", safe_errors),
        )

    @app.exception_handler(Exception)
    async def _unhandled_exc(_req: Request, exc: Exception) -> JSONResponse:
        # Never leak raw exception messages (could contain secrets or SQL details).
        return JSONResponse(
            status_code=500,
            content=_error_payload(
                "internal_error", f"Internal server error ({type(exc).__name__})"
            ),
        )

    # ---------------------------------------------------------- dependencies
    def current_user(request: Request) -> SessionClaims:
        token: str | None = None
        auth_header = request.headers.get("Authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        elif SESSION_COOKIE_NAME in request.cookies:
            token = request.cookies[SESSION_COOKIE_NAME]
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required"
            )
        claims = plat.auth_tokens.verify(token)
        if claims is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session"
            )
        user = plat.users.get_by_id(claims.user_id)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="User account unavailable"
            )
        if plat.users.is_token_revoked(claims.jti) or (
            user.sessions_valid_after is not None
            and claims.iat < int(_aware(user.sessions_valid_after).timestamp() * 1000)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session"
            )
        # Role revocation takes effect immediately: a token never carries more roles than
        # the user currently holds. New grants still need a fresh sign-in (ADR-043).
        current = frozenset(Role(r) for r in user.roles)
        if not claims.roles <= current:
            claims = dataclasses.replace(claims, roles=claims.roles & current)
        return claims

    def require_project(project_id: str, user: SessionClaims) -> ProjectRow:
        row = plat.projects.get_for_user(
            project_id, user.user_id, is_global_admin=Role.ADMIN in user.roles
        )
        if row is None:
            # Return 404 to prevent cross-project existence probing.
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
        return row

    def _emit_event(
        *,
        project_id: str,
        actor_id: str,
        event_type: str,
        event_status: str,
        message: str,
        task_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        row = plat.tasks.append_event(
            project_id=project_id,
            task_id=task_id,
            event_type=event_type,
            status=event_status,
            message=message,
            actor_id=actor_id,
            details=details,
        )
        return plat.tasks.event_to_dict(row)

    # ------------------------------------------------------- health & status
    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready")
    def health_ready() -> JSONResponse:
        db_ok = plat.db.ping()
        chain_problems = plat.audit_log.verify_all()
        ready = db_ok and not chain_problems
        payload = {
            "status": "ready" if ready else "degraded",
            "database": "ok" if db_ok else "unavailable",
            "audit_chain": "ok" if not chain_problems else f"issues:{len(chain_problems)}",
            "secret_master_key": (
                "configured" if plat.vault.master_key_configured else "ephemeral_dev"
            ),
            "workers_enabled": active_core.config.workers_enabled,
            "active_validation_enabled": active_core.config.active_validation_enabled,
        }
        return JSONResponse(status_code=200 if ready else 503, content=payload)

    @app.get("/api/v1/policy/status")
    def policy_status() -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "workers_enabled": active_core.config.workers_enabled,
            "active_validation_enabled": active_core.config.active_validation_enabled,
            "kill_switch": active_core.cancellation.killed,
            "capabilities": [
                {
                    "id": c.id,
                    "category": c.category.value,
                    "risk": c.risk.value,
                    "network": c.network.value,
                    "requires_human_approval": c.requires_human_approval,
                    "enabled": active_core.capabilities.is_enabled(c.id),
                }
                for c in active_core.capabilities.catalog()
            ],
        }

    # ------------------------------------------------------------------ auth
    @app.get("/api/v1/auth/status")
    def auth_status() -> dict[str, Any]:
        has_users = plat.users.count() > 0
        mode = ("bootstrap_first_admin" if not has_users
                else "open" if settings.self_registration else "closed")
        return {"has_users": has_users, "registration_mode": mode,
                "registration_open": mode != "closed"}

    @app.post("/api/v1/auth/register", response_model=AuthResponse, status_code=201)
    def register(req: RegisterRequest, response: Response) -> AuthResponse:
        is_first = plat.users.count() == 0
        if not is_first and not settings.self_registration:
            # Closed registration (ADR-049): after the bootstrap admin, accounts are
            # created by an administrator (POST /api/v1/admin/users).
            raise HTTPException(status_code=403, detail="Self-registration is disabled")
        if plat.users.get_by_email(req.email) is not None:
            raise HTTPException(status_code=409, detail="An account with this email already exists")
        roles = (
            (
                Role.ADMIN,
                Role.ANALYST,
                Role.ENGAGEMENT_APPROVER,
                Role.ACTION_APPROVER,
                Role.REVIEWER,
            )
            if is_first
            else (Role.ANALYST,)
        )
        user = plat.users.create(
            email=req.email,
            display_name=req.display_name,
            password_hash=hash_password(req.password),
            roles=roles,
        )
        plat.audit_log.append(
            actor=Principal(id=user.id, kind=PrincipalKind.HUMAN, roles=frozenset(roles)),
            action=AuditAction.AUTH_EVENT,
            outcome="registered",
            subject_id=user.id,
            details={"email": user.email, "bootstrap_admin": is_first},
        )
        token = plat.auth_tokens.issue(
            user_id=user.id,
            email=user.email,
            display_name=user.display_name,
            roles=frozenset(roles),
        )
        response.set_cookie(
            SESSION_COOKIE_NAME, token, httponly=True, samesite="strict",
            secure=settings.cookie_secure, max_age=settings.session_hours * 3600,
        )
        return AuthResponse(access_token=token, user=_user_response(user))

    @app.post("/api/v1/auth/login", response_model=AuthResponse)
    def login(req: LoginRequest, request: Request, response: Response) -> AuthResponse:
        acct = "acct:" + req.email.strip().lower()
        client = "ip:" + (request.client.host if request.client else "unknown")
        if plat.login_throttle.blocked(acct, client):
            plat.audit_log.append(
                actor=Principal(id="anonymous", kind=PrincipalKind.HUMAN, roles=frozenset()),
                action=AuditAction.AUTH_EVENT, outcome="login_throttled",
                details={"email": req.email},
            )
            raise HTTPException(status_code=429, detail="Too many failed sign-in attempts")
        user = plat.users.get_by_email(req.email)
        if (
            user is None
            or not user.is_active
            or not verify_password(req.password, user.password_hash)
        ):
            plat.login_throttle.failure(acct, client)
            plat.audit_log.append(
                actor=Principal(id="anonymous", kind=PrincipalKind.HUMAN, roles=frozenset()),
                action=AuditAction.AUTH_EVENT, outcome="login_failed",
                details={"email": req.email},
            )
            raise HTTPException(status_code=401, detail="Invalid email or password")
        plat.login_throttle.success(acct)
        roles = frozenset(Role(r) for r in user.roles)
        plat.audit_log.append(
            actor=Principal(id=user.id, kind=PrincipalKind.HUMAN, roles=roles),
            action=AuditAction.AUTH_EVENT,
            outcome="login",
            subject_id=user.id,
            details={"email": user.email},
        )
        token = plat.auth_tokens.issue(
            user_id=user.id, email=user.email, display_name=user.display_name, roles=roles
        )
        response.set_cookie(
            SESSION_COOKIE_NAME, token, httponly=True, samesite="strict",
            secure=settings.cookie_secure, max_age=settings.session_hours * 3600,
        )
        return AuthResponse(access_token=token, user=_user_response(user))

    @app.post("/api/v1/auth/logout")
    def logout(request: Request, response: Response) -> dict[str, str]:
        token = request.headers.get("Authorization", "")[7:].strip() or request.cookies.get(
            SESSION_COOKIE_NAME, "")
        claims = plat.auth_tokens.verify(token) if token else None
        if claims is not None and claims.jti:
            plat.users.revoke_token(claims.jti, claims.user_id, claims.exp)  # server-side
        response.delete_cookie(SESSION_COOKIE_NAME)
        return {"status": "logged_out"}

    @app.get("/api/v1/auth/me", response_model=UserResponse)
    def me(user: SessionClaims = Depends(current_user)) -> UserResponse:  # noqa: B008
        row = plat.users.get_by_id(user.user_id)
        if row is None:
            raise HTTPException(status_code=404, detail="User not found")
        return _user_response(row)

    # -------------------------------------------------------------- projects
    @app.get("/api/v1/projects", response_model=list[ProjectResponse])
    def list_projects(user: SessionClaims = Depends(current_user)) -> list[ProjectResponse]:  # noqa: B008
        rows = plat.projects.list_for_user(
            user.user_id, is_global_admin=Role.ADMIN in user.roles
        )
        return [_project_response(r, plat) for r in rows]

    @app.post("/api/v1/projects", response_model=ProjectResponse, status_code=201)
    def create_project(
        req: CreateProjectRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> ProjectResponse:
        row = plat.projects.create(
            name=req.name,
            description=req.description,
            owner_id=user.user_id,
            classification=req.classification,
            external_processing_allowed=req.external_processing_allowed,
        )
        plat.audit_log.append(
            actor=user.to_principal(),
            action=AuditAction.PROJECT_CREATED,
            outcome="created",
            project_id=row.id,
            subject_id=row.id,
            details={
                "name": row.name,
                "classification": row.classification,
                "namespace": row.namespace,
                "external_processing_allowed": row.external_processing_allowed,
            },
        )
        _emit_event(
            project_id=row.id,
            actor_id=user.user_id,
            event_type="project.created",
            event_status="completed",
            message=f"Project '{row.name}' created with isolation namespace {row.namespace}.",
            details={"namespace": row.namespace},
        )
        return _project_response(row, plat)

    @app.get("/api/v1/projects/{project_id}", response_model=ProjectResponse)
    def get_project(
        project_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> ProjectResponse:
        return _project_response(require_project(project_id, user), plat)

    @app.patch("/api/v1/projects/{project_id}", response_model=ProjectResponse)
    def update_project(
        project_id: str,
        req: UpdateProjectRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> ProjectResponse:
        require_project(project_id, user)
        updated = plat.projects.update(
            project_id,
            name=req.name,
            description=req.description,
            classification=req.classification,
            external_processing_allowed=req.external_processing_allowed,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail="Project not found")
        plat.audit_log.append(
            actor=user.to_principal(),
            action=AuditAction.PROJECT_UPDATED,
            outcome="updated",
            project_id=project_id,
            subject_id=project_id,
            details={
                "external_processing_allowed": updated.external_processing_allowed,
                "classification": updated.classification,
            },
        )
        ext_label = "allowed" if updated.external_processing_allowed else "blocked"
        _emit_event(
            project_id=project_id,
            actor_id=user.user_id,
            event_type="project.updated",
            event_status="completed",
            message=f"Project settings updated (external processing: {ext_label}).",
        )
        return _project_response(updated, plat)

    @app.get("/api/v1/projects/{project_id}/members")
    def list_members(
        project_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        return [
            {
                "id": mem.id,
                "user_id": usr.id,
                "email": usr.email,
                "display_name": usr.display_name,
                "roles": mem.roles,
                "created_at": _iso(mem.created_at),
            }
            for mem, usr in plat.projects.list_members(project_id)
        ]

    @app.post("/api/v1/projects/{project_id}/members", status_code=201)
    def add_member(
        project_id: str,
        req: AddProjectMemberRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        proj = require_project(project_id, user)
        if proj.owner_id != user.user_id and Role.ADMIN not in user.roles:
            raise HTTPException(
                status_code=403, detail="Only project owner or admin can manage members"
            )
        target = plat.users.get_by_email(req.email)
        if target is None:
            raise HTTPException(status_code=404, detail="Target user not found")
        mem = plat.projects.add_member(project_id=project_id, user_id=target.id, roles=req.roles)
        _emit_event(
            project_id=project_id,
            actor_id=user.user_id,
            event_type="project.member_added",
            event_status="completed",
            message=(
                f"Added member {target.email} with roles "
                f"{', '.join(r.value for r in req.roles)}."
            ),
        )
        return {
            "id": mem.id,
            "user_id": target.id,
            "email": target.email,
            "roles": mem.roles,
        }

    # ------------------------------------------ engagements / wizard API
    @app.get("/api/v1/projects/{project_id}/engagements")
    def list_engagements(
        project_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        return [_serialize_engagement(r) for r in plat.engagements.list_for_project(project_id)]

    @app.post("/api/v1/projects/{project_id}/engagements", status_code=201)
    def create_assessment(
        project_id: str,
        req: CreateAssessmentRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        proj = require_project(project_id, user)
        # Validate primary target URL with Phase 1 reject-don't-normalise parser.
        lab_hosts = frozenset(h.strip().lower() for h in req.lab_hosts if h.strip())
        try:
            primary_parsed = parse_target(req.target_url)
        except TargetError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid target_url: {exc}") from exc
        boundary_err = check_network_boundary(primary_parsed, req.environment, lab_hosts)
        if boundary_err is not None:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Target URL violates {req.environment.value} network boundary "
                    f"({boundary_err.value}): private, loopback, and metadata hosts "
                    "are denied in production."
                ),
            )

        include_urls = [req.target_url, *req.approved_assets]
        includes: list[ScopeTarget] = []
        seen_keys: set[tuple[str, str, int | None, str, bool]] = set()
        for idx, raw_url in enumerate(include_urls):
            if not raw_url.strip():
                continue
            try:
                p = parse_target(raw_url.strip())
                st = _parse_scope_target(
                    raw_url.strip(),
                    kind=req.target_kind if idx == 0 else TargetKind.WEB_ORIGIN,
                    include_subdomains=req.include_subdomains if idx == 0 else False,
                )
            except (TargetError, ValidationError) as exc:
                raise HTTPException(
                    status_code=422, detail=f"Invalid approved asset '{raw_url}': {exc}"
                ) from exc
            b_err = check_network_boundary(p, req.environment, lab_hosts)
            if b_err is not None:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Approved asset '{raw_url}' violates "
                        f"{req.environment.value} network boundary."
                    ),
                )
            key = (st.scheme, st.host, st.port, st.path_prefix, st.include_subdomains)
            if key not in seen_keys:
                seen_keys.add(key)
                includes.append(st)

        excludes: list[ScopeTarget] = []
        for raw_ex in req.exclusions:
            if not raw_ex.strip():
                continue
            try:
                excludes.append(
                    _parse_scope_target(
                        raw_ex.strip(), kind=TargetKind.WEB_ORIGIN, include_subdomains=False
                    )
                )
            except (TargetError, ValidationError) as exc:
                raise HTTPException(
                    status_code=422, detail=f"Invalid exclusion URL '{raw_ex}': {exc}"
                ) from exc

        caps: set[str] = set()
        for cat in req.task_categories:
            caps.update(_CATEGORY_TO_CAPABILITIES.get(cat, ()))
        if not caps:
            raise HTTPException(
                status_code=422, detail="At least one valid task category is required"
            )

        if req.external_processing_allowed and not proj.external_processing_allowed:
            raise HTTPException(
                status_code=422,
                detail=(
                    "Cannot enable external processing on an assessment while disabled "
                    "at the project level."
                ),
            )

        now = utcnow()
        win_start = req.window_start or now
        win_end = req.window_end or (now + timedelta(days=14))
        try:
            engagement = ApprovedEngagement(
                id=new_id("eng"),
                version=1,
                project_id=project_id,
                name=req.name,
                authorization_reference=req.authorization_reference,
                environment=req.environment,
                scope=EngagementScope(
                    include=tuple(includes),
                    exclude=tuple(excludes),
                    lab_hosts=lab_hosts,
                ),
                allowed_capabilities=frozenset(caps),
                budget=ExecutionBudget(
                    max_requests=req.budget.max_requests,
                    max_wall_seconds=req.budget.max_wall_seconds,
                    max_tokens=req.budget.max_tokens,
                    max_tasks=req.budget.max_tasks,
                ),
                data_handling=DataHandling(
                    external_processing_allowed=req.external_processing_allowed,
                    allowed_model_providers=frozenset(req.allowed_model_providers),
                    trace_export_allowed=req.trace_export_allowed,
                ),
                window_start=win_start,
                window_end=win_end,
                approved_by=user.user_id,
                approved_at=now,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        principal = user.to_principal()
        if principal.has_role(Role.ENGAGEMENT_APPROVER):
            rec = active_core.engagements.register(engagement, principal)
            eng_status = rec.status
            pinned_digest = rec.pinned_digest
        else:
            # Non-approver creates a pending/suspended envelope awaiting human approval.
            eng_status = EngagementStatus.SUSPENDED
            pinned_digest = engagement.digest()
            plat.audit_log.append(
                actor=principal,
                action=AuditAction.ENGAGEMENT_REGISTERED,
                outcome="awaiting_approval",
                project_id=project_id,
                engagement_id=engagement.id,
                details={"version": 1, "digest": pinned_digest},
            )

        row = plat.engagements.save(
            engagement=engagement,
            pinned_digest=pinned_digest,
            status=eng_status,
            target_url=req.target_url,
            task_categories=req.task_categories,
        )
        task_row = plat.tasks.create_task(
            project_id=project_id,
            engagement_id=engagement.id,
            title=f"Assessment configured: {engagement.name}",
            category="configuration",
            status=(
                TaskStatus.BLOCKED.value
                if not active_core.config.workers_enabled
                else TaskStatus.PLANNED.value
            ),
            message=(
                f"Scope pinned ({pinned_digest[:12]}). "
                "Execution workers remain disabled in Phase 2."
            ),
            created_by=user.user_id,
        )
        _emit_event(
            project_id=project_id,
            task_id=task_row.id,
            actor_id=user.user_id,
            event_type="assessment.configured",
            event_status=task_row.status,
            message=(
                f"Assessment '{engagement.name}' saved for {req.target_url} "
                f"({eng_status.value}; workers disabled in Phase 2)."
            ),
            details={
                "engagement_id": engagement.id,
                "digest": pinned_digest,
                "environment": req.environment.value,
                "categories": req.task_categories,
            },
        )
        return _serialize_engagement(row)

    @app.get("/api/v1/projects/{project_id}/engagements/{engagement_id}")
    def get_engagement(
        project_id: str,
        engagement_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        row = plat.engagements.get_for_project(project_id, engagement_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        return _serialize_engagement(row)

    @app.post("/api/v1/projects/{project_id}/engagements/{engagement_id}/status")
    def set_engagement_status(
        project_id: str,
        engagement_id: str,
        req: UpdateEngagementStatusRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        principal = user.to_principal()
        if not principal.has_role(Role.ENGAGEMENT_APPROVER):
            raise HTTPException(
                status_code=403,
                detail="Only a human engagement approver can change engagement status",
            )
        try:
            row = plat.engagements.update_status(project_id, engagement_id, req.status)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if row is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        if active_core.engagements.get(engagement_id) is not None:
            active_core.engagements.set_status(engagement_id, req.status, principal)
        _emit_event(
            project_id=project_id,
            actor_id=user.user_id,
            event_type="engagement.status_changed",
            event_status=req.status.value,
            message=f"Engagement {engagement_id} status changed to {req.status.value}.",
            details={"engagement_id": engagement_id, "status": req.status.value},
        )
        return _serialize_engagement(row)

    # ------------------------------------------------- model gateway/settings
    @app.get("/api/v1/models/providers")
    def list_providers() -> list[dict[str, Any]]:
        return [
            {
                "kind": spec.kind.value,
                "display_name": spec.display_name,
                "description": spec.description,
                "external": spec.external,
                "requires_api_key": spec.requires_api_key,
                "requires_base_url": spec.requires_base_url,
                "requires_api_version": spec.requires_api_version,
                "default_base_url": spec.default_base_url,
                "default_model": spec.default_model,
                "sample_models": list(spec.sample_models),
            }
            for spec in PROVIDER_SPECS.values()
        ]

    @app.get("/api/v1/projects/{project_id}/models", response_model=list[ModelConfigResponse])
    def list_models(
        project_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[ModelConfigResponse]:
        require_project(project_id, user)
        return [_serialize_model_config(r, plat) for r in plat.models.list_for_project(project_id)]

    @app.post(
        "/api/v1/projects/{project_id}/models",
        response_model=ModelConfigResponse,
        status_code=201,
    )
    def create_model(
        project_id: str,
        req: CreateModelConfigRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> ModelConfigResponse:
        require_project(project_id, user)
        spec = PROVIDER_SPECS[req.provider]
        if spec.requires_base_url and not req.base_url:
            raise HTTPException(
                status_code=422, detail=f"{spec.display_name} requires a base_url"
            )
        if spec.requires_api_version and not req.api_version:
            raise HTTPException(
                status_code=422, detail=f"{spec.display_name} requires an api_version"
            )
        secret_ref_id: str | None = None
        if req.api_key and req.api_key.strip():
            meta = plat.vault.put(
                project_id=project_id,
                label=f"{req.provider.value}:{req.display_name}",
                provider=req.provider.value,
                value=req.api_key.strip(),
                created_by=user.user_id,
            )
            secret_ref_id = meta.ref_id
        row = plat.models.create(
            project_id=project_id,
            provider=req.provider.value,
            model_name=req.model_name,
            display_name=req.display_name,
            base_url=req.base_url or spec.default_base_url,
            api_version=req.api_version,
            secret_ref_id=secret_ref_id,
            is_default=req.is_default,
            enabled=req.enabled,
            settings=_limits_json({}, req.max_output_tokens, req.timeout_seconds,
                                  req.token_budget, clear_budget=False),
            created_by=user.user_id,
        )
        plat.audit_log.append(
            actor=user.to_principal(),
            action=AuditAction.MODEL_CONFIG_UPDATED,
            outcome="created",
            project_id=project_id,
            subject_id=row.id,
            details={
                "provider": row.provider,
                "model_name": row.model_name,
                "secret_configured": secret_ref_id is not None,
            },
        )
        _emit_event(
            project_id=project_id,
            actor_id=user.user_id,
            event_type="model.configured",
            event_status="completed",
            message=f"Model '{row.display_name}' ({row.provider}/{row.model_name}) configured.",
            details={"model_config_id": row.id, "secret_configured": secret_ref_id is not None},
        )
        return _serialize_model_config(row, plat)

    @app.patch(
        "/api/v1/projects/{project_id}/models/{config_id}",
        response_model=ModelConfigResponse,
    )
    def update_model(
        project_id: str,
        config_id: str,
        req: UpdateModelConfigRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> ModelConfigResponse:
        require_project(project_id, user)
        existing = plat.models.get_for_project(project_id, config_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Model configuration not found")
        secret_ref_id: str | None = None
        if req.clear_api_key and existing.secret_ref_id:
            plat.vault.delete(existing.secret_ref_id, project_id=project_id)
        elif req.api_key and req.api_key.strip():
            meta = plat.vault.put(
                project_id=project_id,
                label=f"{existing.provider}:{req.display_name or existing.display_name}",
                provider=existing.provider,
                value=req.api_key.strip(),
                created_by=user.user_id,
                ref_id=existing.secret_ref_id,
            )
            secret_ref_id = meta.ref_id
        updated = plat.models.update(
            project_id,
            config_id,
            model_name=req.model_name,
            display_name=req.display_name,
            base_url=req.base_url,
            clear_base_url=req.clear_base_url,
            api_version=req.api_version,
            secret_ref_id=secret_ref_id,
            clear_secret=req.clear_api_key,
            is_default=req.is_default,
            enabled=req.enabled,
            settings=_limits_json(existing.settings_json, req.max_output_tokens,
                                  req.timeout_seconds, req.token_budget,
                                  clear_budget=req.clear_token_budget),
        )
        if updated is None:
            raise HTTPException(status_code=404, detail="Model configuration not found")
        plat.audit_log.append(
            actor=user.to_principal(),
            action=AuditAction.MODEL_CONFIG_UPDATED,
            outcome="updated",
            project_id=project_id,
            subject_id=config_id,
            details={
                "provider": updated.provider,
                "model_name": updated.model_name,
                "secret_configured": updated.secret_ref_id is not None,
                "secret_rotated": bool(req.api_key),
            },
        )
        return _serialize_model_config(updated, plat)

    @app.delete("/api/v1/projects/{project_id}/models/{config_id}")
    def delete_model(
        project_id: str,
        config_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, str]:
        require_project(project_id, user)
        secret_ref = plat.models.delete(project_id, config_id)
        if secret_ref is None and plat.models.get_for_project(project_id, config_id) is None:
            pass
        if secret_ref:
            plat.vault.delete(secret_ref, project_id=project_id)
        plat.audit_log.append(
            actor=user.to_principal(),
            action=AuditAction.MODEL_CONFIG_DELETED,
            outcome="deleted",
            project_id=project_id,
            subject_id=config_id,
        )
        return {"status": "deleted"}

    @app.post("/api/v1/projects/{project_id}/models/{config_id}/test")
    def test_model(
        project_id: str,
        config_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        proj = require_project(project_id, user)
        row = plat.models.get_for_project(project_id, config_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Model configuration not found")
        task_row = plat.tasks.create_task(
            project_id=project_id,
            engagement_id=None,
            title=f"Model test: {row.display_name}",
            category="model_test",
            status=TaskStatus.RUNNING.value,
            message=f"Testing {row.provider}/{row.model_name}...",
            created_by=user.user_id,
        )
        outcome = plat.model_gateway.test_config(
            config=row,
            actor=user.to_principal(),
            external_processing_allowed=proj.external_processing_allowed,
        )
        status_label = "ok" if outcome.ok else "failed"
        plat.models.record_test_result(
            project_id,
            config_id,
            status=status_label,
            latency_ms=outcome.latency_ms,
            error=outcome.error,
            preview=outcome.preview,
        )
        plat.tasks.update_task(
            task_row.id,
            status=TaskStatus.COMPLETED.value if outcome.ok else TaskStatus.FAILED.value,
            message=(
                outcome.preview
                if outcome.ok and outcome.preview
                else (outcome.error or status_label)
            ),
        )
        _emit_event(
            project_id=project_id,
            task_id=task_row.id,
            actor_id=user.user_id,
            event_type="model.tested",
            event_status=TaskStatus.COMPLETED.value if outcome.ok else TaskStatus.FAILED.value,
            message=(
                f"Model test {'passed' if outcome.ok else 'failed'} for {row.display_name} "
                f"({row.provider}/{row.model_name}, {outcome.latency_ms}ms)."
            ),
            details={
                "model_config_id": config_id,
                "ok": outcome.ok,
                "error_kind": outcome.error_kind.value if outcome.error_kind else None,
                "deterministic": outcome.deterministic,
            },
        )
        return {
            "ok": outcome.ok,
            "provider": outcome.provider.value,
            "model": outcome.model,
            "latency_ms": outcome.latency_ms,
            "preview": outcome.preview,
            "error_kind": outcome.error_kind.value if outcome.error_kind else None,
            "error": outcome.error,
            "deterministic": outcome.deterministic,
        }

    # ------------------------------------------------------------ registries
    @app.get("/api/v1/registries/{kind}")
    def list_registry(
        kind: str,
        _user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        try:
            return plat.registries.list_entries(kind)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/registries/{kind}/{entry_id}")
    def get_registry_entry(
        kind: str,
        entry_id: str,
        _user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        try:
            versions = plat.registries.get_entry_versions(kind, entry_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if not versions:
            raise HTTPException(status_code=404, detail="Registry entry not found")
        return versions

    @app.post("/api/v1/registries/{kind}", status_code=201)
    def create_registry_entry(
        kind: str,
        req: CreateRegistryEntryRequest,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        metadata: dict[str, Any] = {}
        if req.referenced_capabilities:
            metadata["referenced_capabilities"] = req.referenced_capabilities
        if req.system_prompts:
            metadata["system_prompts"] = req.system_prompts
        if req.skills:
            metadata["skills"] = req.skills
        try:
            return plat.registries.create_version(
                actor=user.to_principal(),
                kind=kind,
                entry_id=req.entry_id,
                version=req.version,
                name=req.name,
                description=req.description,
                content_text=req.content_text,
                metadata=metadata,
            )
        except RegistryAccessError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/registries/{kind}/{entry_id}/{version}/review")
    def review_registry_entry(
        kind: str,
        entry_id: str,
        version: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return plat.registries.review_version(
                actor=user.to_principal(),
                kind=kind,
                entry_id=entry_id,
                version=version,
            )
        except RegistryAccessError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --------------------------------------------------- tasks, events, audit
    @app.get("/api/v1/projects/{project_id}/tasks")
    def list_tasks(
        project_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        return [plat.tasks.task_to_dict(t) for t in plat.tasks.list_tasks(project_id)]

    @app.get("/api/v1/projects/{project_id}/events")
    def list_events(
        project_id: str,
        after_seq: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        return [
            plat.tasks.event_to_dict(e)
            for e in plat.tasks.list_events(project_id, after_seq=after_seq, limit=limit)
        ]

    @app.get("/api/v1/projects/{project_id}/events/stream")
    async def stream_events(
        project_id: str,
        after_seq: int = Query(default=0, ge=0),
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> StreamingResponse:
        require_project(project_id, user)

        async def _generator() -> AsyncIterator[str]:
            cursor = after_seq
            # Emit initial backlog then stream live updates for ~30s before clean reconnect.
            for _ in range(30):
                rows = plat.tasks.list_events(project_id, after_seq=cursor, limit=50)
                for row in rows:
                    cursor = row.seq
                    payload = json.dumps(plat.tasks.event_to_dict(row))
                    yield f"id: {row.seq}\nevent: status\ndata: {payload}\n\n"
                if not rows:
                    yield ": keepalive\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(
            _generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/v1/projects/{project_id}/audit")
    def list_project_audit(
        project_id: str,
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> dict[str, Any]:
        require_project(project_id, user)
        events = plat.audit_log.events(project_id=project_id)
        problems = plat.audit_log.verify_all()
        return {
            "chain_verified": len(problems) == 0,
            "problems": problems,
            "integrity_note": "Hash chain verifies log tamper-evidence only, not event truth.",
            "events": [e.model_dump(mode="json") for e in reversed(events)],
        }

    # Phase 3: capability enablement, Recon Agent and analyst-led browser workspace.
    register_recon_routes(app, plat, current_user, require_project)
    # Phase 4: application graph, feature tree, test-case catalog and coverage.
    register_mapping_routes(app, plat, current_user, require_project)
    # Phase 5: Knowledge Hub, GraphRAG, source grounding and reviewed memory.
    register_knowledge_routes(app, plat, current_user, require_project)
    # Phase 6: LangGraph orchestrator.
    register_orchestrator_routes(app, plat, current_user, require_project)
    # Phase 7: specialist review waves, verification, independent audit and review.
    register_review_routes(app, plat, current_user, require_project)
    # Phase 8: reports, role administration and engagement overview.
    register_report_routes(app, plat, current_user, require_project)
    register_admin_routes(app, plat, current_user, require_project)
    # Phase 10.5: live workflow visualization (events, SSE stream, pause).
    register_workflow_routes(app, plat, current_user, require_project)
    register_intelligence_routes(app, plat, current_user, require_project)

    # Phase 9 (ADR-054): the project boundary is a structural guard, not a per-handler
    # convention. Every route under /projects/{project_id} first resolves this dependency,
    # before body validation and before any handler code, so an outsider gets 404 for
    # every project-scoped route regardless of payload or handler implementation.
    def project_guard(project_id: str, user: SessionClaims = Depends(current_user)) -> None:  # noqa: B008
        require_project(project_id, user)

    guarded = 0
    for route in app.routes:
        if isinstance(route, APIRoute) and "{project_id}" in route.path:
            route.dependant.dependencies.insert(0, get_parameterless_sub_dependant(
                depends=Depends(project_guard), path=route.path_format))
            guarded += 1
    app.state.project_guarded_routes = guarded

    return app


def _create_phase1_readonly_app(core: Core) -> FastAPI:
    app = FastAPI(title="secassess", version=__version__, docs_url=None, redoc_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/policy/status")
    def policy_status() -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "workers_enabled": core.config.workers_enabled,
            "active_validation_enabled": core.config.active_validation_enabled,
            "kill_switch": core.cancellation.killed,
            "capabilities": [
                {
                    "id": c.id,
                    "category": c.category.value,
                    "risk": c.risk.value,
                    "network": c.network.value,
                    "requires_human_approval": c.requires_human_approval,
                    "enabled": core.capabilities.is_enabled(c.id),
                }
                for c in core.capabilities.catalog()
            ],
        }

    return app


def get_asgi_app() -> FastAPI:
    return create_app()
