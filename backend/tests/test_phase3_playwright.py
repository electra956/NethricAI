"""Phase 3 acceptance with a real browser: Playwright/Chromium against the lab fixture.

Skipped (not failed) when the optional ``browser`` extra or Chromium is unavailable;
run ``uv sync --extra browser`` and ``python -m playwright install --only-shell chromium``.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from secassess.contracts.audit import AuditAction
from secassess.contracts.recon import AuthState, ObservationOrigin, ReconModule, SessionStatus
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.recon.agent import ImportStatus
from secassess.recon.parsers import ImportFormat

from .conftest import ANALYST, APPROVER
from .phase3_support import build_lab_rig, lab_engagement, serve

pytest.importorskip("playwright.sync_api")
from secassess.workers.playwright_driver import PlaywrightDriver

P = "proj-lab"


@pytest.fixture(scope="module")
def lab() -> Iterator[tuple[int, Any, PlaywrightDriver]]:
    app, state = create_demo_app()
    with serve(app) as port:
        try:
            driver = PlaywrightDriver(nav_timeout_ms=10_000)
        except Exception as exc:  # browser binary missing on this host
            pytest.skip(f"Chromium unavailable: {type(exc).__name__}")
        try:
            yield port, state, driver
        finally:
            driver.close()


def _session(rig: Any, base: str, role: str) -> str:
    ws = rig.workspace
    p = ws.request_session(engagement_id="eng-lab", analyst=ANALYST, start_url=base + "/",
                           role_label=role, extra_auth_paths=("/mfa",))
    ws.approve(p.request.request_id, APPROVER, P)
    return str(ws.open_session(p.request.request_id, ANALYST, P).session_id)


def test_fixture_mapped_via_manual_navigation_and_imported_inventory(lab: Any) -> None:
    port, state, driver = lab
    base = f"http://127.0.0.1:{port}"
    rig = build_lab_rig(lab_engagement(port), driver)
    ws = rig.workspace

    # 1) Imported inventory (lab fixture export).
    r = rig.agent.run_import(
        engagement_id="eng-lab", requested_by=ANALYST, origin=ObservationOrigin.LAB_FIXTURE,
        source_label="demo_fixture", fmt=ImportFormat.LINES, modules=list(ReconModule),
        content=f"127.0.0.1\n{base}/robots.txt\n{base}/admin\n".encode(),
    )
    assert r.status is ImportStatus.COMPLETED

    # 2) Analyst-led login + MFA in a real browser, credentials via SecretRef.
    sid = _session(rig, base, "user")
    ref = rig.vault.put(P, "role:user", FIXTURE_USERS["demo-user"][0])
    ws.navigate(sid, ANALYST, base + "/login", project_id=P)
    ws.fill(sid, ANALYST, "#username", project_id=P, value="demo-user")
    ws.fill(sid, ANALYST, "#password", project_id=P, secret_ref=ref)
    nav = ws.click(sid, ANALYST, "#login-submit", project_id=P)
    assert nav.navigation.url.endswith("/mfa")
    assert [u.rsplit("/", 1)[-1] for u in nav.navigation.redirect_chain] == ["login", "mfa"]
    ws.fill(sid, ANALYST, "#code", project_id=P, value=MFA_CODE)
    nav = ws.click(sid, ANALYST, "#mfa-submit", project_id=P)
    assert nav.navigation.title == "Dashboard"
    ws.mark_authenticated(sid, ANALYST, project_id=P)

    # 3) Approved navigation; page JS fetch() is captured through the guard.
    nav = ws.navigate(sid, ANALYST, base + "/dashboard", project_id=P)
    urls = {q.url for q in nav.requests if q.outcome == "permitted"}
    assert base + "/static/app.js" in urls
    assert base + "/api/v1/items" in urls

    # 4) Redirect out of scope is re-checked at the hop and blocked; excluded path blocked.
    nav = ws.navigate(sid, ANALYST, base + "/go?to=https://external.example/landing",
                      project_id=P)
    assert any(q.url.startswith("https://external.example") and q.outcome == "blocked"
               for q in nav.requests)
    nav = ws.navigate(sid, ANALYST, base + "/go?to=/admin", project_id=P)
    assert any(q.block_reason == "target_excluded" for q in nav.requests)
    assert nav.navigation.title != "Admin"

    # 5) Expired app session is detected and contained.
    state.expire_all_sessions()
    nav = ws.navigate(sid, ANALYST, base + "/profile", project_id=P)
    assert nav.session.auth_state is AuthState.EXPIRED

    # 6) Logout revokes the browser context.
    nav = ws.navigate(sid, ANALYST, base + "/logout", project_id=P)
    assert nav.session.status is SessionStatus.REVOKED

    obs = rig.store.list(P)
    mods = {o.module for o in obs}
    assert {ReconModule.DOMAIN_INVENTORY, ReconModule.HTTP_METADATA,
            ReconModule.CONTENT_ENDPOINTS, ReconModule.JS_API_REFERENCES,
            ReconModule.TECHNOLOGY_HEADERS} <= mods
    assert all(rig.recorder.verify(P, o.id).ok for o in obs)  # type: ignore[union-attr]

    # No password, MFA code or session token in observations, evidence or audit.
    joined = json.dumps([o.model_dump(mode="json") for o in obs])
    joined += json.dumps([e.model_dump(mode="json") for e in rig.core.audit.events()])
    for o in obs:
        for eid in o.evidence_refs:
            ev = rig.core.evidence.get(P, eid)
            joined += rig.core.evidence._store.get(P, ev.artifact.storage_ref).decode()
    for secret in [FIXTURE_USERS["demo-user"][0], MFA_CODE, *state.issued_tokens]:
        assert secret not in joined
    assert any(e.action is AuditAction.BROWSER_REQUEST and e.outcome == "blocked"
               for e in rig.core.audit.events())


def test_roles_get_isolated_contexts(lab: Any) -> None:
    port, _, driver = lab
    base = f"http://127.0.0.1:{port}"
    rig = build_lab_rig(lab_engagement(port), driver)
    ws = rig.workspace
    roles = {}
    for role, user in (("user", "demo-user"), ("admin", "demo-admin")):
        sid = _session(rig, base, role)
        ws.navigate(sid, ANALYST, base + "/login", project_id=P)
        ws.fill(sid, ANALYST, "#username", project_id=P, value=user)
        ws.fill(sid, ANALYST, "#password", project_id=P, value=FIXTURE_USERS[user][0])
        ws.click(sid, ANALYST, "#login-submit", project_id=P)
        ws.fill(sid, ANALYST, "#code", project_id=P, value=MFA_CODE)
        ws.click(sid, ANALYST, "#mfa-submit", project_id=P)
        roles[role] = sid
    for role, sid in roles.items():
        nav = ws.navigate(sid, ANALYST, base + "/dashboard", project_id=P)
        assert nav.navigation.title == "Dashboard"
        snap = ws.snapshot(sid, ANALYST, project_id=P)
        assert snap.session.role_label == role
    ws.close_all()
    assert all(ws.info(s, P).status is SessionStatus.REVOKED for s in roles.values())


def test_websockets_and_kill_switch(lab: Any) -> None:
    port, _, driver = lab
    base = f"http://127.0.0.1:{port}"
    rig = build_lab_rig(lab_engagement(port), driver)
    sid = _session(rig, base, "user")
    nav = rig.workspace.navigate(sid, ANALYST, base + "/live", project_id=P)
    ws_blocked = [q for q in nav.requests if q.resource_type == "websocket"]
    assert ws_blocked and ws_blocked[0].block_reason == "websocket_not_permitted"
    rig.core.cancellation.kill_all()
    rig.workspace.sweep()
    assert rig.workspace.info(sid, P).status is SessionStatus.CANCELLED
