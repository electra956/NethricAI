"""Isolated, analyst-led browser workspace.

Authorization model (ADR-017):

1. An analyst requests a session for an engagement, a start URL and a *test role*.
   This is an ``ActionRequest`` for ``mapping.browser_snapshot``, which always needs a
   human approval from someone other than the requester.
2. The policy service decides; the ``ExecutionGate`` executes the signed, single-use
   ALLOW decision by opening a fresh, isolated browser context (the handler).
3. The session is bounded by the approval expiry, a hard TTL, an idle TTL and the
   engagement budget. Every network request the browser makes, including each
   redirect hop and sub-resource, is re-checked here (scope, exclusions, network
   boundary, resolved IP in production, engagement status, cancellation, protective
   control backoff, budget) and audited as permitted or blocked.

Capture is minimal: sanitized URLs, response metadata, form schema. Field values,
cookies, request header values and session tokens are never captured or exported.
"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol
from urllib.parse import urlsplit

from secassess import __version__
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import (
    ActionRequest,
    ApprovalRecord,
    AuthorizationDecision,
    RequestOrigin,
    ResourceEstimate,
)
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, utcnow
from secassess.contracts.engagement import EngagementStatus, Environment
from secassess.contracts.observation import SourceKind, UntrustedContent
from secassess.contracts.recon import (
    AuthState,
    BrowserSessionInfo,
    NavigationRecord,
    ObservationOrigin,
    ReconModule,
    RequestMetadata,
    SessionStatus,
)
from secassess.contracts.task import TaskStatus
from secassess.execution.gate import ExecutionContext
from secassess.policy.budgets import BudgetExceededError
from secassess.policy.scope import TargetError, check_network_boundary, check_scope, parse_target
from secassess.recon.modules import run_modules
from secassess.recon.recorder import CaptureContext, ObservationRecorder
from secassess.recon.sanitize import (
    clean_text,
    request_header_names,
    sanitize_response_headers,
    sanitize_url,
)
from secassess.security.redaction import SecretRef, redact_text
from secassess.wiring import Core

from .capture import capture_records, sanitize_forms
from .driver import (
    BrowserContextHandle,
    BrowserDriver,
    GuardVerdict,
    InterceptedRequest,
    InterceptedResponse,
    RawPageState,
)
from .protective import ProtectiveControlTracker

CAPABILITY = "mapping.browser_snapshot"
TOOL_NAME = "secassess.browser_workspace"
WORKSPACE_PRINCIPAL = Principal(id="svc.browser_workspace", kind=PrincipalKind.SYSTEM)
_ROLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")
_EXPIRED_STATUSES = {401, 419, 440}
_SCRIPT_TYPES = ("javascript", "ecmascript")
MAX_BUFFERED_REQUESTS = 5000  # capture buffer cap; every request is still audited
ALL_MODULES = frozenset(
    {
        ReconModule.HTTP_METADATA,
        ReconModule.TECHNOLOGY_HEADERS,
        ReconModule.CONTENT_ENDPOINTS,
        ReconModule.JS_API_REFERENCES,
        ReconModule.PROTECTIVE_CONTROLS,
        ReconModule.DOMAIN_INVENTORY,
    }
)


class SecretResolver(Protocol):
    def resolve(self, ref: SecretRef, *, project_id: str) -> str: ...


# ------------------------------------------------------------------------- errors
class WorkspaceError(Exception):
    code = "workspace_error"


class SessionNotFoundError(WorkspaceError):
    code = "session_not_found"


class SessionAccessDeniedError(WorkspaceError):
    code = "session_access_denied"


class SessionUnavailableError(WorkspaceError):
    code = "session_unavailable"


class NavigationRefusedError(WorkspaceError):
    code = "navigation_refused"

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class SessionDeniedError(WorkspaceError):
    code = "session_denied"

    def __init__(self, reasons: Sequence[str]) -> None:
        super().__init__(", ".join(reasons))
        self.reasons = tuple(reasons)


class BrowserActionError(WorkspaceError):
    code = "browser_action_failed"


# --------------------------------------------------------------------- config/state
@dataclass(frozen=True)
class WorkspaceConfig:
    max_session_ttl: timedelta = timedelta(minutes=30)
    idle_ttl: timedelta = timedelta(minutes=10)
    max_sessions_per_engagement: int = 4
    allowed_methods: frozenset[str] = frozenset({"GET", "HEAD", "POST", "OPTIONS"})
    max_redirects: int = 10
    max_requests_per_action: int = 200

    def __post_init__(self) -> None:
        if not (timedelta(0) < self.idle_ttl <= self.max_session_ttl <= timedelta(hours=8)):
            raise ValueError("session TTLs must be positive, idle <= max <= 8h")


@dataclass
class PendingSession:
    request: ActionRequest
    project_id: str
    role_label: str
    start_url: str
    auth_paths: tuple[str, ...]
    logout_path: str | None
    approvals: list[ApprovalRecord] = field(default_factory=list)


@dataclass
class _Session:
    session_id: str
    project_id: str
    engagement_id: str
    engagement_digest: str
    environment: Environment
    task_id: str
    decision: AuthorizationDecision
    role_label: str
    owner_id: str
    auth_paths: tuple[str, ...]
    logout_path: str | None
    opened_at: datetime
    expires_at: datetime
    last_activity: datetime
    status: SessionStatus = SessionStatus.ACTIVE
    auth_state: AuthState = AuthState.UNAUTHENTICATED
    status_reason: str | None = None
    handle: BrowserContextHandle | None = None
    permitted: int = 0
    blocked: int = 0
    # capture buffer for the current analyst action
    requests: list[RequestMetadata] = field(default_factory=list)
    scripts: list[tuple[str, str]] = field(default_factory=list)
    nav_hops: int = 0
    action_requests: int = 0
    current_url: str | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)
    op_lock: threading.Lock = field(default_factory=threading.Lock)

    def on_auth_path(self, path: str) -> bool:
        return any(path == p or path.startswith(p.rstrip("/") + "/") for p in self.auth_paths)


@dataclass(frozen=True)
class NavigationResult:
    session: BrowserSessionInfo
    navigation: NavigationRecord
    requests: tuple[RequestMetadata, ...]
    observation_ids: tuple[str, ...]
    evidence_id: str | None


def _method(raw: str) -> str:
    m = re.sub(r"[^A-Z]", "", raw.upper())[:7]
    return m if len(m) >= 3 else "GET"


def _path(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return ""


# --------------------------------------------------------------------------- guard
class _SessionGuard:
    """RequestInterceptor bound to one session. Runs on the driver's thread."""

    def __init__(self, ws: BrowserWorkspace, s: _Session) -> None:
        self._ws = ws
        self._s = s

    def on_request(self, request: InterceptedRequest) -> GuardVerdict:
        s = self._s
        method = _method(request.method)
        with s.lock:
            s.action_requests += 1
            if request.is_navigation:
                s.nav_hops += 1
            too_many = (
                s.nav_hops > self._ws.config.max_redirects + 1
                or s.action_requests > self._ws.config.max_requests_per_action
            )
        reason = "too_many_requests_or_redirects" if too_many else None
        reason = reason or self._ws._evaluate(s, request.url, method, request.is_navigation)
        if reason is None:
            rec = self._ws._core.engagements.get(s.engagement_id)
            try:
                if rec is None:
                    raise BudgetExceededError("engagement vanished")
                self._ws._core.budgets.consume(
                    (rec.engagement.id, rec.engagement.version),
                    ResourceEstimate(requests=1, tokens=0, wall_seconds=0, tasks=0),
                    rec.engagement.budget,
                )
            except BudgetExceededError:
                reason = "budget_exhausted"
        clean = sanitize_url(request.url)
        self._ws._record_request(
            s,
            RequestMetadata(
                method=method,
                url=clean.url if clean else "[invalid]",
                resource_type=request.resource_type[:40] or "other",
                outcome="permitted" if reason is None else "blocked",
                block_reason=reason,
                request_header_names=request_header_names(request.header_names),
            ),
            navigation=request.is_navigation,
        )
        return GuardVerdict(reason is None, reason)

    def on_response(self, response: InterceptedResponse) -> None:
        s = self._s
        clean = sanitize_url(response.request.url)
        if clean is None:
            return
        headers = sanitize_response_headers(response.headers)
        method = _method(response.request.method)
        with s.lock:
            for i in range(len(s.requests) - 1, -1, -1):
                r = s.requests[i]
                if (
                    r.outcome == "permitted"
                    and r.status is None
                    and r.url == clean.url
                    and r.method == method
                ):
                    s.requests[i] = r.model_copy(
                        update={"status": response.status, "response_headers": headers}
                    )
                    break
            ctype = headers.get("content-type", "").lower()
            if response.body is not None and (
                response.request.resource_type == "script"
                or any(t in ctype for t in _SCRIPT_TYPES)
            ):
                s.scripts.append((clean.url, response.body.decode("utf-8", errors="replace")))
        host = (urlsplit(clean.url).hostname or "").lower()
        until = self._ws.protective.note(s.engagement_id, host, response.status, response.headers)
        if until is not None:
            self._ws._core.audit.append(
                actor=WORKSPACE_PRINCIPAL,
                action=AuditAction.PROTECTIVE_CONTROL,
                outcome="backoff",
                project_id=s.project_id,
                engagement_id=s.engagement_id,
                subject_id=s.session_id,
                details={"host": host, "status": response.status, "until": until.isoformat()},
            )

    def on_blocked_channel(self, kind: str, url: str) -> None:
        clean = sanitize_url(url.replace("ws://", "http://", 1).replace("wss://", "https://", 1))
        self._ws._record_request(
            self._s,
            RequestMetadata(
                method="GET",
                url=clean.url if clean else "[invalid]",
                resource_type=kind[:40],
                outcome="blocked",
                block_reason=f"{kind}_not_permitted"[:80],
            ),
            navigation=False,
        )


# ----------------------------------------------------------------------- workspace
class BrowserWorkspace:
    def __init__(
        self,
        *,
        core: Core,
        recorder: ObservationRecorder,
        driver: BrowserDriver,
        vault: SecretResolver | None = None,
        config: WorkspaceConfig | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._core = core
        self._recorder = recorder
        self._driver = driver
        self._vault = vault
        self.config = config or WorkspaceConfig()
        self._clock = clock
        self.protective = ProtectiveControlTracker(clock)
        self._pending: dict[str, PendingSession] = {}
        self._opening: dict[str, PendingSession] = {}
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()

    def install(self, admin: Principal) -> None:
        """Explicit admin step: wire the session-open handler behind the execution gate."""
        self._core.gate.register_handler(CAPABILITY, self._open_handler, admin)

    # ------------------------------------------------------------- request/approve
    def request_session(
        self,
        *,
        engagement_id: str,
        analyst: Principal,
        start_url: str,
        role_label: str,
        login_path: str = "/login",
        extra_auth_paths: Sequence[str] = (),
        logout_path: str | None = "/logout",
    ) -> PendingSession:
        if analyst.kind is not PrincipalKind.HUMAN or not analyst.has_role(Role.ANALYST):
            raise SessionAccessDeniedError("browser sessions are analyst-led (human analysts)")
        if not _ROLE_RE.match(role_label):
            raise WorkspaceError("invalid test role label")
        paths = (login_path, *extra_auth_paths, *([logout_path] if logout_path else []))
        if not all(_PATH_RE.match(p) for p in paths):
            raise WorkspaceError("auth/logout paths must be simple absolute paths")
        rec = self._core.engagements.get(engagement_id)
        if rec is None:
            raise SessionNotFoundError("engagement not found")
        eng = rec.engagement
        with self._lock:
            live = sum(
                1
                for s in self._sessions.values()
                if s.engagement_id == engagement_id and s.status is SessionStatus.ACTIVE
            )
        if live >= self.config.max_sessions_per_engagement:
            raise WorkspaceError("too many active sessions for this engagement")
        request = ActionRequest(
            request_id=new_id("req"),
            engagement_id=eng.id,
            engagement_version=eng.version,
            engagement_digest=rec.pinned_digest,
            task_id=new_id("task"),
            capability_id=CAPABILITY,
            target=start_url,
            environment=eng.environment,
            requested_by=analyst,
            origin=RequestOrigin.ANALYST,
            derived_from_untrusted=False,
            estimate=ResourceEstimate(
                requests=1,
                tokens=0,
                wall_seconds=int(self.config.max_session_ttl.total_seconds()),
                tasks=1,
            ),
        )
        pending = PendingSession(
            request=request,
            project_id=eng.project_id,
            role_label=role_label,
            start_url=start_url,
            auth_paths=(login_path, *extra_auth_paths),
            logout_path=logout_path,
        )
        with self._lock:
            self._pending[request.request_id] = pending
        self._core.audit.append(
            actor=analyst,
            action=AuditAction.BROWSER_SESSION,
            outcome="requested",
            project_id=eng.project_id,
            engagement_id=eng.id,
            subject_id=request.request_id,
            details={"role": role_label, "start_url": start_url, "task_id": request.task_id},
        )
        return pending

    def pending(self, request_id: str, project_id: str) -> PendingSession:
        with self._lock:
            p = self._pending.get(request_id)
        if p is None or p.project_id != project_id:
            raise SessionNotFoundError("session request not found")
        return p

    def approve(self, request_id: str, approver: Principal, project_id: str) -> ApprovalRecord:
        p = self.pending(request_id, project_id)
        record = self._core.approvals.approve(p.request, approver)  # raises ApprovalError
        with self._lock:
            p.approvals.append(record)
        return record

    def open_session(
        self, request_id: str, actor: Principal, project_id: str
    ) -> BrowserSessionInfo:
        p = self.pending(request_id, project_id)
        if actor.id != p.request.requested_by.id or actor.kind is not PrincipalKind.HUMAN:
            raise SessionAccessDeniedError("only the requesting analyst can open the session")
        decision = self._core.policy.decide(p.request, list(p.approvals))
        if not decision.allowed:
            raise SessionDeniedError([r.value for r in decision.reasons])
        with self._lock:
            self._opening[p.request.task_id] = p
        try:
            result = self._core.gate.execute(p.request, decision)
        finally:
            with self._lock:
                self._opening.pop(p.request.task_id, None)
        session = self._by_task(p.request.task_id)
        if result.status is not TaskStatus.COMPLETED or session is None:
            if session is not None:
                self._close(session, SessionStatus.CANCELLED, result.reason)
            raise SessionDeniedError([result.reason])
        with self._lock:
            self._pending.pop(request_id, None)
        return self._info(session)

    def _open_handler(self, ctx: ExecutionContext) -> UntrustedContent:
        with self._lock:
            p = self._opening.get(ctx.request.task_id)
        if p is None:
            raise LookupError("no staged session request")
        now = self._clock()
        approved_until = [a.expires_at for a in p.approvals if a.approval_id in set(
            ctx.decision.approval_ids
        )]
        expires = min([now + self.config.max_session_ttl, *approved_until])
        s = _Session(
            session_id=new_id("bws"),
            project_id=p.project_id,
            engagement_id=ctx.request.engagement_id,
            engagement_digest=ctx.decision.engagement_digest,
            environment=ctx.request.environment,
            task_id=ctx.request.task_id,
            decision=ctx.decision,
            role_label=p.role_label,
            owner_id=ctx.request.requested_by.id,
            auth_paths=p.auth_paths,
            logout_path=p.logout_path,
            opened_at=now,
            expires_at=expires,
            last_activity=now,
        )
        # A brand-new context per session: no shared cookies, storage or cache between
        # projects, engagements, test roles or analysts.
        s.handle = self._driver.new_context(interceptor=_SessionGuard(self, s))
        with self._lock:
            self._sessions[s.session_id] = s
        self._core.audit.append(
            actor=WORKSPACE_PRINCIPAL,
            action=AuditAction.BROWSER_SESSION,
            outcome="opened",
            project_id=s.project_id,
            engagement_id=s.engagement_id,
            subject_id=s.session_id,
            details={
                "role": s.role_label,
                "decision_id": ctx.decision.decision_id,
                "expires_at": s.expires_at.isoformat(),
                "driver": f"{self._driver.name}/{self._driver.version}",
            },
        )
        return UntrustedContent.of(json.dumps({"opened": s.session_id}), "application/json")

    # ----------------------------------------------------------- policy recheck
    def _evaluate(
        self,
        s: _Session,
        url: str,
        method: str,
        navigation: bool,
        *,
        analyst_initiated: bool = False,
    ) -> str | None:
        now = self._clock()
        cancel = self._core.cancellation
        with s.lock:
            status, auth_state = s.status, s.auth_state
            if status is not SessionStatus.ACTIVE:
                return f"session_{status.value}"
            if now >= s.expires_at:
                return "session_expired"
            if now >= s.last_activity + self.config.idle_ttl:
                return "session_idle_expired"
        if cancel.killed:
            return "kill_switch"
        if cancel.is_cancelled(s.engagement_id, s.task_id):
            return "cancelled"
        rec = self._core.engagements.get(s.engagement_id)
        if (
            rec is None
            or rec.status is not EngagementStatus.APPROVED
            or rec.pinned_digest != s.engagement_digest
        ):
            return "engagement_not_active"
        eng = rec.engagement
        if not (eng.window_start <= now < eng.window_end):
            return "outside_window"
        if method not in self.config.allowed_methods:
            return "method_not_permitted"
        try:
            t = parse_target(url)
        except TargetError as exc:
            return exc.reason.value
        if (b := check_network_boundary(t, eng.environment, eng.scope.lab_hosts)) is not None:
            return b.value
        if (r := check_scope(eng.scope, t)) is not None:
            return r.value
        if eng.environment is Environment.PRODUCTION and t.ip is None:
            ips = self._driver.resolve(t.host)
            if not ips:
                return "dns_resolution_failed"
            for raw in ips:
                try:
                    ip = ipaddress.ip_address(raw.split("%", 1)[0])
                except ValueError:
                    return "resolved_ip_boundary"
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                    ip = ip.ipv4_mapped
                if not ip.is_global or ip.is_multicast:
                    return "resolved_ip_boundary"
        if self.protective.blocked_until(s.engagement_id, t.host) is not None:
            return "protective_control_backoff"
        # While the application session is expired, the analyst may only head for the
        # login/MFA paths; browser follow-ups of an auth form are still scope-checked.
        if (
            auth_state is AuthState.EXPIRED
            and navigation
            and analyst_initiated
            and not s.on_auth_path(t.path)
            and t.path != s.logout_path  # logging out is always allowed
        ):
            return "app_session_expired"
        return None

    def _record_request(self, s: _Session, meta: RequestMetadata, *, navigation: bool) -> None:
        with s.lock:
            if len(s.requests) < MAX_BUFFERED_REQUESTS:
                s.requests.append(meta)
            if meta.outcome == "permitted":
                s.permitted += 1
            else:
                s.blocked += 1
        self._core.audit.append(
            actor=WORKSPACE_PRINCIPAL,
            action=AuditAction.BROWSER_REQUEST,
            outcome=meta.outcome,
            project_id=s.project_id,
            engagement_id=s.engagement_id,
            subject_id=s.session_id,
            details={
                "method": meta.method,
                "url": meta.url,
                "resource_type": meta.resource_type,
                "navigation": navigation,
                "reason": meta.block_reason,
            },
        )

    # --------------------------------------------------------------- lifecycle
    def _by_task(self, task_id: str) -> _Session | None:
        with self._lock:
            return next((s for s in self._sessions.values() if s.task_id == task_id), None)

    def _get(self, session_id: str, project_id: str, actor: Principal) -> _Session:
        with self._lock:
            s = self._sessions.get(session_id)
        # Cross-project access looks exactly like a missing session.
        if s is None or s.project_id != project_id:
            raise SessionNotFoundError("session not found")
        if actor.kind is not PrincipalKind.HUMAN or actor.id != s.owner_id:
            self._core.audit.append(
                actor=actor,
                action=AuditAction.BROWSER_SESSION,
                outcome="access_denied",
                project_id=s.project_id,
                engagement_id=s.engagement_id,
                subject_id=s.session_id,
            )
            raise SessionAccessDeniedError("only the owning analyst can drive this session")
        return s

    def _close(self, s: _Session, status: SessionStatus, reason: str) -> None:
        with s.lock:
            if s.status is not SessionStatus.ACTIVE and s.handle is None:
                return
            if s.status is SessionStatus.ACTIVE:
                s.status, s.status_reason = status, reason
            handle, s.handle = s.handle, None
        if handle is not None:
            try:
                handle.close()  # destroys cookies, storage and cache of this context
            except Exception:  # noqa: S110 - closing is best effort; state is already final
                pass
        self._core.audit.append(
            actor=WORKSPACE_PRINCIPAL,
            action=AuditAction.BROWSER_SESSION,
            outcome=s.status.value,
            project_id=s.project_id,
            engagement_id=s.engagement_id,
            subject_id=s.session_id,
            details={"reason": s.status_reason, "context_closed": handle is not None},
        )

    def _refresh(self, s: _Session) -> None:
        if s.status is not SessionStatus.ACTIVE:
            return
        now = self._clock()
        cancel = self._core.cancellation
        rec = self._core.engagements.get(s.engagement_id)
        if cancel.killed:
            self._close(s, SessionStatus.CANCELLED, "kill_switch")
        elif cancel.is_cancelled(s.engagement_id, s.task_id):
            self._close(s, SessionStatus.CANCELLED, "cancelled")
        elif (
            rec is None
            or rec.status is not EngagementStatus.APPROVED
            or rec.pinned_digest != s.engagement_digest
        ):
            self._close(s, SessionStatus.CANCELLED, "engagement_not_active")
        elif now >= s.expires_at:
            self._close(s, SessionStatus.EXPIRED, "session_ttl_reached")
        elif now >= s.last_activity + self.config.idle_ttl:
            self._close(s, SessionStatus.EXPIRED, "idle_ttl_reached")

    def sweep(self) -> None:
        """Close every session that expired or was cancelled (also on kill switch)."""
        with self._lock:
            sessions = list(self._sessions.values())
        for s in sessions:
            self._refresh(s)

    def close_all(self, reason: str = "workspace_shutdown") -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for s in sessions:
            self._close(s, SessionStatus.REVOKED, reason)

    def _active(self, session_id: str, project_id: str, actor: Principal) -> _Session:
        s = self._get(session_id, project_id, actor)
        self._refresh(s)
        if s.status is not SessionStatus.ACTIVE or s.handle is None:
            raise SessionUnavailableError(f"session is {s.status.value}: {s.status_reason}")
        return s

    def _info(self, s: _Session) -> BrowserSessionInfo:
        with s.lock:
            return BrowserSessionInfo(
                session_id=s.session_id,
                project_id=s.project_id,
                engagement_id=s.engagement_id,
                task_id=s.task_id,
                decision_id=s.decision.decision_id,
                role_label=s.role_label,
                owner_id=s.owner_id,
                status=s.status,
                auth_state=s.auth_state,
                opened_at=s.opened_at,
                expires_at=s.expires_at,
                idle_expires_at=s.last_activity + self.config.idle_ttl,
                requests_permitted=s.permitted,
                requests_blocked=s.blocked,
                status_reason=s.status_reason,
            )

    def info(self, session_id: str, project_id: str) -> BrowserSessionInfo:
        with self._lock:
            s = self._sessions.get(session_id)
        if s is None or s.project_id != project_id:
            raise SessionNotFoundError("session not found")
        self._refresh(s)
        return self._info(s)

    def list_sessions(
        self, project_id: str, engagement_id: str | None = None
    ) -> list[BrowserSessionInfo]:
        self.sweep()
        with self._lock:
            sessions = [
                s
                for s in self._sessions.values()
                if s.project_id == project_id
                and (engagement_id is None or s.engagement_id == engagement_id)
            ]
        return [self._info(s) for s in sorted(sessions, key=lambda x: x.opened_at)]

    # ------------------------------------------------------------ analyst actions
    def navigate(
        self, session_id: str, actor: Principal, url: str, *, project_id: str
    ) -> NavigationResult:
        s = self._active(session_id, project_id, actor)
        reason = self._evaluate(s, url, "GET", navigation=True, analyst_initiated=True)
        if reason is not None:
            clean = sanitize_url(url)
            self._record_request(
                s,
                RequestMetadata(
                    method="GET",
                    url=clean.url if clean else "[invalid]",
                    resource_type="document",
                    outcome="blocked",
                    block_reason=f"analyst_navigation:{reason}"[:80],
                ),
                navigation=True,
            )
            raise NavigationRefusedError(reason)
        handle = s.handle
        assert handle is not None
        return self._run(s, actor, lambda: handle.goto(url), requested_url=url)

    def click(
        self, session_id: str, actor: Principal, selector: str, *, project_id: str
    ) -> NavigationResult:
        s = self._active(session_id, project_id, actor)
        with s.lock:
            expired = s.auth_state is AuthState.EXPIRED
            here = _path(s.current_url) if s.current_url else ""
        if expired and not s.on_auth_path(here):
            raise NavigationRefusedError("app_session_expired")
        handle = s.handle
        assert handle is not None
        return self._run(s, actor, lambda: handle.click(selector[:500]), requested_url=None)

    def snapshot(self, session_id: str, actor: Principal, *, project_id: str) -> NavigationResult:
        s = self._active(session_id, project_id, actor)
        handle = s.handle
        assert handle is not None
        return self._run(s, actor, handle.snapshot, requested_url=None)

    def fill(
        self,
        session_id: str,
        actor: Principal,
        selector: str,
        *,
        project_id: str,
        secret_ref: SecretRef | None = None,
        value: str | None = None,
    ) -> BrowserSessionInfo:
        """Type into a field. The value is never logged, captured, stored or returned."""
        if (secret_ref is None) == (value is None):
            raise WorkspaceError("provide exactly one of secret_ref or value")
        s = self._active(session_id, project_id, actor)
        if secret_ref is not None:
            if self._vault is None:
                raise WorkspaceError("no secret vault configured")
            # The vault enforces project isolation for the reference.
            text = self._vault.resolve(secret_ref, project_id=s.project_id)
            source = "vault_ref"
        else:
            text = value or ""
            source = "analyst_input"
        handle = s.handle
        assert handle is not None
        with s.op_lock:
            try:
                handle.fill(selector[:500], text)
            except Exception:
                raise BrowserActionError("fill failed (details withheld)") from None
            finally:
                del text
        with s.lock:
            s.last_activity = self._clock()
        self._core.audit.append(
            actor=actor,
            action=AuditAction.BROWSER_SESSION,
            outcome="field_filled",
            project_id=s.project_id,
            engagement_id=s.engagement_id,
            subject_id=s.session_id,
            details={"selector": clean_text(selector, 200), "value_source": source},
        )
        return self._info(s)

    def mark_authenticated(
        self, session_id: str, actor: Principal, *, project_id: str
    ) -> BrowserSessionInfo:
        """The analyst attests that login (and MFA) completed in this session."""
        s = self._active(session_id, project_id, actor)
        with s.lock:
            s.auth_state = AuthState.AUTHENTICATED
            s.last_activity = self._clock()
        self._core.audit.append(
            actor=actor,
            action=AuditAction.BROWSER_SESSION,
            outcome="login_attested",
            project_id=s.project_id,
            engagement_id=s.engagement_id,
            subject_id=s.session_id,
            details={"role": s.role_label},
        )
        return self._info(s)

    def logout(self, session_id: str, actor: Principal, *, project_id: str) -> BrowserSessionInfo:
        s = self._get(session_id, project_id, actor)
        self._close(s, SessionStatus.REVOKED, "analyst_logout")
        return self._info(s)

    # --------------------------------------------------------- capture pipeline
    def _run(
        self,
        s: _Session,
        actor: Principal,
        op: Callable[[], RawPageState],
        *,
        requested_url: str | None,
    ) -> NavigationResult:
        with s.op_lock:
            # Requests made since the last capture (e.g. the analyst clicking directly in a
            # headed browser window) stay in the buffer and are captured with this action.
            with s.lock:
                s.nav_hops = 0
                s.action_requests = 0
                s.last_activity = self._clock()
            try:
                raw = op()
            except Exception:
                raise BrowserActionError("browser action failed (details withheld)") from None
            with s.lock:
                requests = tuple(s.requests)
                scripts = tuple(s.scripts)
                s.requests.clear()
                s.scripts.clear()
        nav_reqs = [r for r in requests if r.resource_type == "document"]
        chain = tuple(r.url for r in nav_reqs if r.outcome == "permitted")
        final_status = next(
            (r.status for r in reversed(nav_reqs) if r.status is not None), None
        )
        page = sanitize_url(raw.url)
        page_url = page.url if page else (chain[-1] if chain else "[blank]")
        with s.lock:
            s.current_url = page_url
        self._detect_auth_transitions(s, actor, requests, chain, final_status, requested_url)
        navigation = NavigationRecord(
            url=page_url,
            title=clean_text(raw.title, 300),
            status=final_status,
            redirect_chain=chain,
            forms=sanitize_forms(raw.forms, page_url) if page else (),
            auth_state=s.auth_state,
        )
        observation_ids: tuple[str, ...] = ()
        evidence_id: str | None = None
        rec = self._core.engagements.get(s.engagement_id)
        if rec is not None and (requests or navigation.forms):
            records = capture_records(navigation, requests, scripts)
            drafts = run_modules(records, ALL_MODULES, lambda: False)
            doc = {
                "browser_capture": {
                    "workspace_id": s.session_id,
                    "role": s.role_label,
                    "login_state": s.auth_state.value,
                    "navigation": navigation.model_dump(mode="json"),
                    "requests": [r.model_dump(mode="json") for r in requests],
                    "script_urls": [u for u, _ in scripts],
                }
            }
            raw_bytes = redact_text(json.dumps(doc, sort_keys=True))[0].encode("utf-8")
            result = self._recorder.record(
                CaptureContext(
                    engagement=rec.engagement,
                    decision=s.decision,
                    task_id=s.task_id,
                    capability_id=CAPABILITY,
                    collected_by=actor,
                    origin=ObservationOrigin.BROWSER_WORKSPACE,
                    source_kind=SourceKind.BROWSER_SNAPSHOT,
                    source_label=f"browser:{s.role_label}",
                    source_uri=page_url,
                    tool_name=TOOL_NAME,
                    tool_version=f"{__version__}+{self._driver.name}/{self._driver.version}",
                ),
                drafts,
                raw=raw_bytes,
                media_type="application/json",
                summary=f"Analyst-led browser capture ({s.role_label}) of {page_url}",
                evidence_limitations=(
                    "Sanitized capture: no field values, cookie values or request header values.",
                    "Reflects one session, role and moment; content may differ for others.",
                ),
            )
            observation_ids = tuple(o.id for o in result.observations)
            evidence_id = result.evidence.id
        if s.logout_path and any(_path(u) == s.logout_path for u in chain):
            self._close(s, SessionStatus.REVOKED, "application_logout_observed")
        return NavigationResult(self._info(s), navigation, requests, observation_ids, evidence_id)

    def _detect_auth_transitions(
        self,
        s: _Session,
        actor: Principal,
        requests: Sequence[RequestMetadata],
        chain: Sequence[str],
        final_status: int | None,
        requested_url: str | None,
    ) -> None:
        if s.auth_state is not AuthState.AUTHENTICATED:
            return
        login = s.auth_paths[0]
        asked = _path(requested_url) if requested_url else (_path(chain[0]) if chain else "")
        landed = _path(chain[-1]) if chain else ""
        doc_unauthorized = any(
            r.status in _EXPIRED_STATUSES and r.resource_type in {"document", "xhr", "fetch"}
            for r in requests
        )
        bounced = landed == login and asked not in s.auth_paths
        if doc_unauthorized or bounced or final_status in _EXPIRED_STATUSES:
            with s.lock:
                s.auth_state = AuthState.EXPIRED
            self._core.audit.append(
                actor=WORKSPACE_PRINCIPAL,
                action=AuditAction.BROWSER_SESSION,
                outcome="app_session_expired",
                project_id=s.project_id,
                engagement_id=s.engagement_id,
                subject_id=s.session_id,
                details={"role": s.role_label, "detected_by": actor.id},
            )
