"""Phase 3 demo: map the deterministic lab fixture with the Recon Agent + browser workspace.

Runs entirely on loopback against ``secassess.labs.demo_fixture`` inside an
``isolated_lab`` engagement whose only lab host is 127.0.0.1. Nothing here can reach
another host: the workspace guard blocks every non-lab request (try the open redirect).

    uv sync --extra browser
    uv run python -m playwright install --only-shell chromium   # once
    uv run python scripts/phase3_demo.py            # scripted analyst walkthrough
    uv run python scripts/phase3_demo.py --manual   # headed: log in yourself, Enter=capture

Demo-only configuration (workers enabled, capabilities enabled) is built here in code;
shipped configurations keep workers disabled (ADR-015).
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from collections import Counter
from datetime import timedelta

import uvicorn

from secassess.browser.workspace import BrowserWorkspace
from secassess.contracts import (
    ApprovedEngagement,
    EngagementScope,
    Environment,
    ExecutionBudget,
    Principal,
    PrincipalKind,
    Role,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.common import utcnow
from secassess.contracts.recon import ObservationOrigin, ReconModule
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.policy.service import PolicyConfig
from secassess.recon.agent import ReconAgent
from secassess.recon.parsers import ImportFormat
from secassess.recon.recorder import ObservationRecorder
from secassess.recon.store import InMemoryObservationStore
from secassess.security.redaction import InMemorySecretVault
from secassess.wiring import build_core
from secassess.workers.playwright_driver import PlaywrightDriver

APPROVER = Principal(id="h.approver", kind=PrincipalKind.HUMAN,
                     roles=frozenset({Role.ENGAGEMENT_APPROVER, Role.ACTION_APPROVER}))
ANALYST = Principal(id="h.analyst", kind=PrincipalKind.HUMAN, roles=frozenset({Role.ANALYST}))
ADMIN = Principal(id="h.admin", kind=PrincipalKind.HUMAN, roles=frozenset({Role.ADMIN}))
P, E = "proj-demo", "eng-demo"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manual", action="store_true", help="headed browser, analyst drives it")
    args = ap.parse_args()

    app, _state = create_demo_app()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    port = int(server.servers[0].sockets[0].getsockname()[1])
    base = f"http://127.0.0.1:{port}"
    print(f"Lab fixture at {base} (loopback only)")

    now = utcnow()
    eng = ApprovedEngagement(
        id=E, version=1, project_id=P, name="Acme demo fixture",
        authorization_reference="LAB-FIXTURE-001 (local deterministic fixture)",
        environment=Environment.ISOLATED_LAB,
        scope=EngagementScope(
            include=(ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host="127.0.0.1",
                                 port=port),),
            exclude=(ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host="127.0.0.1",
                                 port=port, path_prefix="/admin"),),
            lab_hosts=frozenset({"127.0.0.1"}),
        ),
        allowed_capabilities=frozenset({"inventory.import", "mapping.browser_snapshot"}),
        budget=ExecutionBudget(max_requests=500, max_wall_seconds=7200, max_tokens=1,
                               max_tasks=20),
        window_start=now - timedelta(minutes=5), window_end=now + timedelta(hours=2),
        approved_by=APPROVER.id,
    )
    core = build_core(PolicyConfig(workers_enabled=True))  # demo-only opt-in
    core.engagements.register(eng, APPROVER)
    store = InMemoryObservationStore()
    recorder = ObservationRecorder(evidence=core.evidence, store=store, audit=core.audit)
    agent = ReconAgent(core, recorder)
    driver = PlaywrightDriver(headless=not args.manual)
    vault = InMemorySecretVault()
    ws = BrowserWorkspace(core=core, recorder=recorder, driver=driver, vault=vault)
    for cap in ("inventory.import", "mapping.browser_snapshot"):  # explicit admin step
        core.capabilities.enable(cap, ADMIN)
    agent.install(ADMIN)
    ws.install(ADMIN)

    r = agent.run_import(
        engagement_id=E, requested_by=ANALYST, origin=ObservationOrigin.LAB_FIXTURE,
        source_label="demo_fixture", fmt=ImportFormat.LINES, modules=list(ReconModule),
        content=f"127.0.0.1\nportal.acme-demo.test\n{base}/robots.txt\n".encode(),
    )
    print(f"Inventory import: {r.status.value}, {len(r.observation_ids)} observations")

    pending = ws.request_session(engagement_id=E, analyst=ANALYST, start_url=base + "/",
                                 role_label="user", extra_auth_paths=("/mfa",))
    ws.approve(pending.request.request_id, APPROVER, P)  # independent human approval
    sid = ws.open_session(pending.request.request_id, ANALYST, P).session_id
    print(f"Browser session {sid} opened (role=user)")

    if args.manual:
        print(f"Log in yourself: user 'demo-user' / '{FIXTURE_USERS['demo-user'][0]}', "
              f"MFA {MFA_CODE}. Press Enter to capture, 'q' + Enter to finish.")
        ws.navigate(sid, ANALYST, base + "/login", project_id=P)
        while input().strip().lower() != "q":
            ws.mark_authenticated(sid, ANALYST, project_id=P)
            snap = ws.snapshot(sid, ANALYST, project_id=P)
            print(f"captured {snap.navigation.url} ({len(snap.observation_ids)} observations)")
    else:
        ref = vault.put(P, "role:user", FIXTURE_USERS["demo-user"][0])
        ws.navigate(sid, ANALYST, base + "/login", project_id=P)
        ws.fill(sid, ANALYST, "#username", project_id=P, value="demo-user")
        ws.fill(sid, ANALYST, "#password", project_id=P, secret_ref=ref)
        ws.click(sid, ANALYST, "#login-submit", project_id=P)
        ws.fill(sid, ANALYST, "#code", project_id=P, value=MFA_CODE)
        ws.click(sid, ANALYST, "#mfa-submit", project_id=P)
        ws.mark_authenticated(sid, ANALYST, project_id=P)
        for path in ("/dashboard", "/profile", "/go?to=https://external.example/", "/api/limited"):
            nav = ws.navigate(sid, ANALYST, base + path, project_id=P)
            blocked = [
                f"{q.url} ({q.block_reason})" for q in nav.requests if q.outcome == "blocked"
            ]
            print(f"  {path:40s} -> {nav.navigation.status} blocked={blocked}")
    ws.logout(sid, ANALYST, project_id=P)

    obs = store.list(P)
    print("Observations by module:", dict(Counter(o.module.value for o in obs)))
    print("By scope status:      ", dict(Counter(o.scope_status.value for o in obs)))
    ok = all(v.ok for o in obs if (v := recorder.verify(P, o.id)) is not None)
    print(f"Integrity re-check (byte integrity only): {'ok' if ok else 'FAILED'}")
    print(json.dumps(Counter(e.action.value for e in core.audit.events()), indent=1))
    driver.close()
    server.should_exit = True


if __name__ == "__main__":
    main()
