"""Phase 3: analyst-led browser workspace — scope rechecks, lifecycle, isolation, capture.

Uses a deterministic in-process driver that honours the BrowserDriver contract
(every request and redirect hop goes through the guard). The real Playwright path is
covered by test_phase3_playwright.py.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest

from secassess.browser.workspace import (
    NavigationRefusedError,
    SessionAccessDeniedError,
    SessionDeniedError,
    SessionNotFoundError,
    SessionUnavailableError,
    WorkspaceConfig,
)
from secassess.contracts import (
    EngagementScope,
    Environment,
    ExecutionBudget,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.engagement import EngagementStatus
from secassess.contracts.recon import AuthState, ReconModule, ScopeStatus, SessionStatus
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.policy.approvals import ApprovalError

from .conftest import AGENT, ANALYST, APPROVER, make_engagement
from .phase3_support import FakeDriver, MutableClock, build_lab_rig, lab_engagement

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
P = "proj-lab"
ANALYST2 = Principal(id="h.frank", kind=PrincipalKind.HUMAN, roles=frozenset({Role.ANALYST}))


def _setup(clock: MutableClock | None = None, config: WorkspaceConfig | None = None,
           engagement: Any = None, dns: Any = None) -> tuple[Any, Any, Any]:
    app, state = create_demo_app()
    driver = FakeDriver(app, dns=dns)
    rig = build_lab_rig(engagement or lab_engagement(PORT), driver, ws_config=config, clock=clock)
    return rig, state, driver


def _open(rig: Any, role: str = "user", who: Principal = ANALYST,
          start: str = BASE + "/", eng: str = "eng-lab", project: str = P) -> str:
    ws = rig.workspace
    p = ws.request_session(engagement_id=eng, analyst=who, start_url=start, role_label=role,
                           extra_auth_paths=("/mfa",))
    ws.approve(p.request.request_id, APPROVER, project)
    return str(ws.open_session(p.request.request_id, who, project).session_id)


def _login(rig: Any, sid: str, user: str = "demo-user", who: Principal = ANALYST) -> None:
    ws = rig.workspace
    ref = rig.vault.put(P, f"role:{user}", FIXTURE_USERS[user][0])
    ws.navigate(sid, who, BASE + "/login", project_id=P)
    ws.fill(sid, who, "#username", project_id=P, value=user)
    ws.fill(sid, who, "#password", project_id=P, secret_ref=ref)
    ws.click(sid, who, "#login-form button", project_id=P)
    ws.fill(sid, who, "#code", project_id=P, value=MFA_CODE)
    r = ws.click(sid, who, "#mfa-form button", project_id=P)
    assert r.navigation.url.endswith("/dashboard"), r.navigation
    ws.mark_authenticated(sid, who, project_id=P)


# ---------------------------------------------------------------------- approval
def test_session_needs_independent_human_approval() -> None:
    rig, _, _ = _setup()
    ws = rig.workspace
    p = ws.request_session(engagement_id="eng-lab", analyst=ANALYST, start_url=BASE + "/",
                           role_label="user")
    with pytest.raises(SessionDeniedError) as exc:
        ws.open_session(p.request.request_id, ANALYST, P)
    assert "approval_required" in exc.value.reasons
    with pytest.raises(ApprovalError):  # requester cannot self-approve
        ws.approve(p.request.request_id, Principal(
            id=ANALYST.id, kind=PrincipalKind.HUMAN,
            roles=frozenset({Role.ANALYST, Role.ACTION_APPROVER})), P)
    with pytest.raises(ApprovalError):  # agents never approve
        ws.approve(p.request.request_id, AGENT, P)
    with pytest.raises(SessionAccessDeniedError):  # agents cannot request sessions
        ws.request_session(engagement_id="eng-lab", analyst=AGENT, start_url=BASE + "/",
                           role_label="user")
    ws.approve(p.request.request_id, APPROVER, P)
    with pytest.raises(SessionAccessDeniedError):  # only the requester opens it
        ws.open_session(p.request.request_id, ANALYST2, P)
    info = ws.open_session(p.request.request_id, ANALYST, P)
    assert info.status is SessionStatus.ACTIVE and info.role_label == "user"


def test_out_of_scope_start_url_is_denied_by_policy() -> None:
    rig, _, _ = _setup()
    with pytest.raises(SessionDeniedError) as exc:
        _open(rig, start=BASE + "/admin")
    assert "target_excluded" in exc.value.reasons
    with pytest.raises(SessionDeniedError) as exc:
        _open(rig, start="http://example.com/")
    assert {"target_out_of_scope", "network_boundary"} & set(exc.value.reasons)


def test_shipped_config_denies_sessions() -> None:
    app, _ = create_demo_app()
    rig = build_lab_rig(lab_engagement(PORT), FakeDriver(app), workers_enabled=False)
    with pytest.raises(SessionDeniedError) as exc:
        _open(rig)
    assert "workers_disabled" in exc.value.reasons


# ------------------------------------------------------- mapping + minimal capture
def test_manual_login_mfa_and_mapping_capture_is_minimal() -> None:
    rig, state, _ = _setup()
    sid = _open(rig)
    _login(rig, sid)
    ws = rig.workspace
    r = ws.navigate(sid, ANALYST, BASE + "/profile", project_id=P)
    assert r.navigation.title == "Profile" and r.evidence_id
    form = next(f for f in r.navigation.forms if f.action.endswith("/profile"))
    assert {f.name for f in form.fields} >= {"email", "new_password", "csrf"}
    # Form schema only: values (email, CSRF token, defaults) are never captured.
    blob = json.dumps(r.navigation.model_dump(mode="json"))
    assert "demo@example.test" not in blob and "fixture-csrf" not in blob

    obs = rig.store.list(P)
    mods = {o.module for o in obs}
    assert {ReconModule.HTTP_METADATA, ReconModule.CONTENT_ENDPOINTS,
            ReconModule.TECHNOLOGY_HEADERS, ReconModule.JS_API_REFERENCES} <= mods
    forms = [o for o in obs if o.kind == "form"]
    assert any(o.attributes.get("has_password_field") for o in forms)

    # Passwords, MFA codes and session tokens appear nowhere we store or could export.
    secrets_ = [FIXTURE_USERS["demo-user"][0], MFA_CODE, *state.issued_tokens]
    stored = [json.dumps([o.model_dump(mode="json") for o in obs])]
    stored += [json.dumps(e.model_dump(mode="json")) for e in rig.core.audit.events()]
    stored += [rig.core.evidence._store.get(P, k).decode() for k in
               {rig.core.evidence.get(P, e).artifact.storage_ref
                for o in obs for e in o.evidence_refs}]
    joined = "\n".join(stored)
    for s in secrets_:
        assert s not in joined, "secret leaked into stored/exportable data"


def test_observations_enter_prompts_only_as_fenced_untrusted_data() -> None:
    from secassess.contracts.common import sha256_hex
    from secassess.contracts.observation import UntrustedContent
    from secassess.security.prompt_boundary import PromptEnvelope, ReviewedPrompt

    rig, state, _ = _setup()
    sid = _open(rig)
    _login(rig, sid)
    rig.workspace.navigate(sid, ANALYST, BASE + "/dashboard", project_id=P)
    obs_json = json.dumps([o.model_dump(mode="json") for o in rig.store.list(P)])
    text = "You are the recon agent."
    env = PromptEnvelope(ReviewedPrompt("recon", "1", text, sha256_hex(text.encode())))
    env.add_untrusted("observations", UntrustedContent.of(obs_json, "application/json"))
    system, user = env.render()
    assert system == text and f"untrusted-{env.nonce}" in user
    for secret in [*state.issued_tokens, FIXTURE_USERS["demo-user"][0], MFA_CODE]:
        assert secret not in user


def test_redirects_rechecked_every_hop() -> None:
    rig, _, _ = _setup()
    sid = _open(rig)
    r = rig.workspace.navigate(sid, ANALYST, BASE + "/go?to=https://external.example/landing",
                               project_id=P)
    blocked = [q for q in r.requests if q.outcome == "blocked"]
    assert blocked and blocked[0].url.startswith("https://external.example/")
    assert blocked[0].block_reason == "network_boundary"
    # in-scope redirect is followed, and excluded redirect target is blocked
    r = rig.workspace.navigate(sid, ANALYST, BASE + "/go?to=/admin", project_id=P)
    assert any(q.block_reason == "target_excluded" for q in r.requests)
    r = rig.workspace.navigate(sid, ANALYST, BASE + "/go?to=/docs-page", project_id=P)
    assert r.navigation.url == BASE + "/docs-page" and r.navigation.status == 200
    # blocked hops are audited and become out-of-scope observations, not targets
    audit = [e for e in rig.core.audit.events() if e.action is AuditAction.BROWSER_REQUEST]
    assert any(e.outcome == "blocked" and e.details["reason"] == "network_boundary"
               for e in audit)
    ext = [o for o in rig.store.list(P) if "external.example" in o.subject]
    assert ext and all(o.scope_status is not ScopeStatus.IN_SCOPE for o in ext)


def test_direct_navigation_to_excluded_or_foreign_hosts_refused() -> None:
    rig, _, _ = _setup()
    sid = _open(rig)
    for url, reason in [(BASE + "/admin", "target_excluded"),
                        ("http://169.254.169.254/latest", "network_boundary"),
                        ("http://127.0.0.1:9999/", "target_out_of_scope"),
                        ("http://127.0.0.1:8765/%2e%2e/admin", "target_invalid")]:
        with pytest.raises(NavigationRefusedError) as exc:
            rig.workspace.navigate(sid, ANALYST, url, project_id=P)
        assert exc.value.reason == reason


def test_protective_controls_are_respected() -> None:
    rig, _, _ = _setup()
    sid = _open(rig)
    ws = rig.workspace
    r = ws.navigate(sid, ANALYST, BASE + "/api/limited", project_id=P)
    assert r.navigation.status == 429
    with pytest.raises(NavigationRefusedError) as exc:
        ws.navigate(sid, ANALYST, BASE + "/", project_id=P)
    assert exc.value.reason == "protective_control_backoff"
    events = rig.core.audit.events()
    assert any(e.action is AuditAction.PROTECTIVE_CONTROL for e in events)
    assert any(o.kind == "rate_limit" for o in rig.store.list(P))


def test_waf_block_triggers_backoff() -> None:
    rig, _, _ = _setup()
    sid = _open(rig)
    rig.workspace.navigate(sid, ANALYST, BASE + "/waf-test", project_id=P)
    with pytest.raises(NavigationRefusedError):
        rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)
    assert any(o.kind == "blocked_response" for o in rig.store.list(P))


# ---------------------------------------------------------------- session lifecycle
def test_session_ttl_and_idle_expiry_fail_safe() -> None:
    clock = MutableClock()
    cfg = WorkspaceConfig(max_session_ttl=timedelta(minutes=20), idle_ttl=timedelta(minutes=5))
    rig, _, driver = _setup(clock=clock, config=cfg)
    sid = _open(rig)
    rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)
    clock.advance(minutes=6)  # idle
    with pytest.raises(SessionUnavailableError):
        rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)
    info = rig.workspace.info(sid, P)
    assert info.status is SessionStatus.EXPIRED and info.status_reason == "idle_ttl_reached"
    assert driver.contexts[0].closed  # context destroyed, cookies gone

    sid2 = _open(rig)
    for _ in range(4):
        clock.advance(minutes=4)
        rig.workspace.navigate(sid2, ANALYST, BASE + "/", project_id=P)
    clock.advance(minutes=4)  # 20 min absolute
    with pytest.raises(SessionUnavailableError):
        rig.workspace.navigate(sid2, ANALYST, BASE + "/", project_id=P)
    assert rig.workspace.info(sid2, P).status_reason == "session_ttl_reached"


def test_session_lifetime_bounded_by_approval_expiry() -> None:
    rig, _, _ = _setup()
    ws = rig.workspace
    p = ws.request_session(engagement_id="eng-lab", analyst=ANALYST, start_url=BASE + "/",
                           role_label="user")
    rec = rig.core.approvals.approve(p.request, APPROVER, ttl=timedelta(minutes=3))
    p.approvals.append(rec)
    info = ws.open_session(p.request.request_id, ANALYST, P)
    assert info.expires_at == rec.expires_at


def test_application_session_expiry_detected_and_contained() -> None:
    rig, state, _ = _setup()
    sid = _open(rig)
    _login(rig, sid)
    ws = rig.workspace
    state.expire_all_sessions()  # the application ends the session server-side
    r = ws.navigate(sid, ANALYST, BASE + "/profile", project_id=P)
    assert r.session.auth_state is AuthState.EXPIRED
    assert any(e.outcome == "app_session_expired" for e in rig.core.audit.events())
    with pytest.raises(NavigationRefusedError) as exc:  # no mapping while expired
        ws.navigate(sid, ANALYST, BASE + "/dashboard", project_id=P)
    assert exc.value.reason == "app_session_expired"
    assert r.navigation.url.startswith(BASE + "/login")  # bounced to login by the app
    _login(rig, sid)  # analyst re-authenticates (login/MFA paths remain reachable)
    assert ws.info(sid, P).auth_state is AuthState.AUTHENTICATED


def test_logout_revokes_context() -> None:
    rig, _, driver = _setup()
    sid = _open(rig)
    _login(rig, sid)
    r = rig.workspace.navigate(sid, ANALYST, BASE + "/logout", project_id=P)
    assert r.session.status is SessionStatus.REVOKED
    assert r.session.status_reason == "application_logout_observed"
    assert driver.contexts[0].closed
    with pytest.raises(SessionUnavailableError):
        rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)
    sid2 = _open(rig)
    info = rig.workspace.logout(sid2, ANALYST, project_id=P)
    assert info.status is SessionStatus.REVOKED and driver.contexts[1].closed


def test_cancellation_and_kill_switch_close_sessions() -> None:
    rig, _, driver = _setup()
    sid = _open(rig)
    rig.core.cancellation.cancel_engagement("eng-lab")
    with pytest.raises(SessionUnavailableError):
        rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)
    assert rig.workspace.info(sid, P).status is SessionStatus.CANCELLED
    assert driver.contexts[0].closed

    rig, _, driver = _setup()
    a, b = _open(rig, role="user"), _open(rig, role="admin")
    rig.core.cancellation.kill_all()
    rig.workspace.sweep()
    assert all(rig.workspace.info(s, P).status is SessionStatus.CANCELLED for s in (a, b))
    assert all(c.closed for c in driver.contexts)


def test_task_cancellation_blocks_in_flight_requests() -> None:
    rig, _, _ = _setup()
    sid = _open(rig)
    info = rig.workspace.info(sid, P)
    rig.core.cancellation.cancel_task(info.task_id)
    with pytest.raises(SessionUnavailableError):
        rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)


def test_engagement_suspension_closes_sessions() -> None:
    rig, _, _ = _setup()
    sid = _open(rig)
    rig.core.engagements.set_status("eng-lab", EngagementStatus.SUSPENDED, APPROVER)
    with pytest.raises(SessionUnavailableError):
        rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)


def test_budget_is_enforced_per_request() -> None:
    eng = lab_engagement(PORT, budget=ExecutionBudget(
        max_requests=4, max_wall_seconds=36_000, max_tokens=10, max_tasks=5))
    rig, _, _ = _setup(engagement=eng)
    sid = _open(rig)  # consumes 1 request
    r = rig.workspace.navigate(sid, ANALYST, BASE + "/", project_id=P)  # page + script = 2
    assert all(q.outcome == "permitted" for q in r.requests)
    r = rig.workspace.navigate(sid, ANALYST, BASE + "/docs-page", project_id=P)
    assert any(q.block_reason == "budget_exhausted" for q in r.requests)


# --------------------------------------------------------- isolation and roles
def test_projects_owners_and_roles_are_isolated() -> None:
    rig, _, driver = _setup()
    user_sid = _open(rig, role="user")
    admin_sid = _open(rig, role="admin")
    _login(rig, user_sid, "demo-user")
    _login(rig, admin_sid, "demo-admin")
    # Separate contexts: each role sees only its own identity.
    u, a = driver.contexts
    assert u.client.get(BASE + "/whoami").json()["role"] == "user"
    assert a.client.get(BASE + "/whoami").json()["role"] == "admin"
    # Another project cannot see or drive the session.
    with pytest.raises(SessionNotFoundError):
        rig.workspace.navigate(user_sid, ANALYST, BASE + "/", project_id="proj-other")
    # Another analyst in the same project cannot drive it.
    with pytest.raises(SessionAccessDeniedError):
        rig.workspace.navigate(user_sid, ANALYST2, BASE + "/", project_id=P)
    # Agents can never drive the workspace.
    with pytest.raises(SessionAccessDeniedError):
        rig.workspace.navigate(user_sid, AGENT, BASE + "/", project_id=P)
    # Secret refs are bound to their project.
    foreign = rig.vault.put("proj-other", "role:x", "zzz")
    with pytest.raises(PermissionError):
        rig.workspace.fill(user_sid, ANALYST, "#x", project_id=P, secret_ref=foreign)
    assert rig.workspace.list_sessions("proj-other") == []


def test_production_resolved_ip_boundary_defends_rebinding() -> None:
    app, _ = create_demo_app()
    eng = make_engagement(
        id="eng-prod", project_id=P,
        scope=EngagementScope(include=(
            ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="https", host="app.example.com"),
        )),
        environment=Environment.PRODUCTION,
        allowed_capabilities=frozenset({"inventory.import", "mapping.browser_snapshot"}),
        budget=ExecutionBudget(max_requests=50, max_wall_seconds=36_000, max_tokens=10,
                               max_tasks=5),
    )
    driver = FakeDriver(app, dns={"app.example.com": ("93.184.216.34",)})
    rig = build_lab_rig(eng, driver)
    sid = _open(rig, eng="eng-prod", start="https://app.example.com/")
    r = rig.workspace.navigate(sid, ANALYST, "https://app.example.com/", project_id=P)
    assert r.requests[0].outcome == "permitted"
    driver.dns["app.example.com"] = ("169.254.169.254",)  # DNS rebinding to metadata
    with pytest.raises(NavigationRefusedError) as exc:
        rig.workspace.navigate(sid, ANALYST, "https://app.example.com/x", project_id=P)
    assert exc.value.reason == "resolved_ip_boundary"
    driver.dns.pop("app.example.com")
    with pytest.raises(NavigationRefusedError) as exc:
        rig.workspace.navigate(sid, ANALYST, "https://app.example.com/x", project_id=P)
    assert exc.value.reason == "dns_resolution_failed"


def test_forged_or_replayed_session_open_is_refused() -> None:
    rig, _, _ = _setup()
    ws = rig.workspace
    p = ws.request_session(engagement_id="eng-lab", analyst=ANALYST, start_url=BASE + "/",
                           role_label="user")
    ws.approve(p.request.request_id, APPROVER, P)
    # Tamper: swap the approved request's target after approval -> digest no longer matches.
    p.request = p.request.model_copy(update={"target": BASE + "/profile"})
    with pytest.raises(SessionDeniedError) as exc:
        ws.open_session(p.request.request_id, ANALYST, P)
    assert "approval_invalid" in exc.value.reasons
    # A decision can be used once only (gate single-use).
    p2 = ws.request_session(engagement_id="eng-lab", analyst=ANALYST, start_url=BASE + "/",
                            role_label="user")
    ws.approve(p2.request.request_id, APPROVER, P)
    decision = rig.core.policy.decide(p2.request, list(p2.approvals))
    assert decision.allowed
    rig.workspace._opening[p2.request.task_id] = p2
    first = rig.core.gate.execute(p2.request, decision)
    replay = rig.core.gate.execute(p2.request, decision)
    assert first.status.value == "completed" and replay.reason == "decision already used"
