"""Phase 4 test support: map the lab fixture deterministically through Phase 3 paths."""

from __future__ import annotations

from typing import Any

from secassess.contracts.common import Principal
from secassess.contracts.recon import ObservationOrigin, ReconModule
from secassess.coverage.catalog_loader import baseline_catalog
from secassess.coverage.service import CoverageService, InMemoryCoverageStore
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.mapping.service import InMemoryCorrectionStore, MappingService
from secassess.recon.parsers import ImportFormat

from .conftest import ANALYST, APPROVER
from .phase3_support import FakeDriver, build_lab_rig, lab_engagement

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
P, E = "proj-lab", "eng-lab"


def _session(rig: Any, role: str) -> str:
    ws = rig.workspace
    p = ws.request_session(engagement_id=E, analyst=ANALYST, start_url=BASE + "/",
                           role_label=role, extra_auth_paths=("/mfa",))
    ws.approve(p.request.request_id, APPROVER, P)
    return str(ws.open_session(p.request.request_id, ANALYST, P).session_id)


def _login(rig: Any, sid: str, user: str) -> None:
    ws = rig.workspace
    ws.navigate(sid, ANALYST, BASE + "/login", project_id=P)
    ws.fill(sid, ANALYST, "#username", project_id=P, value=user)
    ws.fill(sid, ANALYST, "#password", project_id=P, value=FIXTURE_USERS[user][0])
    ws.click(sid, ANALYST, "#login-form button", project_id=P)
    ws.fill(sid, ANALYST, "#code", project_id=P, value=MFA_CODE)
    ws.click(sid, ANALYST, "#mfa-form button", project_id=P)
    ws.mark_authenticated(sid, ANALYST, project_id=P)


def map_fixture(analyst: Principal = ANALYST) -> tuple[Any, Any, MappingService, CoverageService]:
    """Inventory import + anonymous probes + two authenticated roles (user, admin)."""
    app, state = create_demo_app()
    rig = build_lab_rig(lab_engagement(PORT), FakeDriver(app))
    paths = ["/robots.txt", "/api/limited", "/waf-test", "/live", "/admin", "/go"]
    rig.agent.run_import(
        engagement_id=E, requested_by=analyst, origin=ObservationOrigin.LAB_FIXTURE,
        source_label="demo_fixture", fmt=ImportFormat.LINES, modules=list(ReconModule),
        content=("\n".join(BASE + p for p in paths) + "\n").encode(),
    )
    ws = rig.workspace
    sid = _session(rig, "user")
    for path in ("/", "/docs-page", "/dashboard", "/profile", "/search", "/api/v1/items"):
        ws.navigate(sid, analyst, BASE + path, project_id=P)  # anonymous probes
    _login(rig, sid, "demo-user")
    for path in ("/dashboard", "/profile", "/api/v1/items", "/whoami"):
        ws.navigate(sid, analyst, BASE + path, project_id=P)
    ws.navigate(sid, analyst, BASE + "/dashboard", project_id=P)
    ws.click(sid, analyst, "#search button", project_id=P)
    ws.navigate(sid, analyst, BASE + "/logout", project_id=P)
    sid2 = _session(rig, "admin")
    _login(rig, sid2, "demo-admin")
    ws.navigate(sid2, analyst, BASE + "/profile", project_id=P)
    ws.logout(sid2, analyst, project_id=P)

    mapping = MappingService(observations=rig.store, evidence=rig.core.evidence,
                             corrections=InMemoryCorrectionStore(), audit=rig.core.audit)
    coverage = CoverageService(
        mapping=mapping, catalog=baseline_catalog, store=InMemoryCoverageStore(),
        evidence=rig.core.evidence, audit=rig.core.audit,
        environment_of=lambda eid: rig.core.engagements.get(eid).engagement.environment,
    )
    return rig, state, mapping, coverage
