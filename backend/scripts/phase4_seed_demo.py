"""Seed a local SQLite database with a mapped lab-fixture engagement (Phase 4 demo/UI check).

Everything goes through the real API and the real browser workspace (Playwright) against
the loopback lab fixture, so the UI shows genuine observations, inferences and evidence.

    uv run python scripts/phase4_seed_demo.py --db ./phase4_demo.db
    # then serve it (same keys!):  see the printed commands

Lab-only demo configuration: workers enabled in code, isolated_lab engagement, 127.0.0.1.
"""

from __future__ import annotations

import argparse
import os
import secrets
import threading
import time
from pathlib import Path

import uvicorn
from fastapi.testclient import TestClient

from secassess.api.app import create_app
from secassess.api.platform import build_platform
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.policy.service import PolicyConfig

KEY_VARS = ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
            "SECASSESS_AUTH_KEY")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="phase4_demo.db")
    ap.add_argument("--keys", default="phase4_demo.keys", help="file to persist demo keys")
    args = ap.parse_args()
    keys_path = Path(args.keys)
    if keys_path.exists():
        keys = dict(line.split("=", 1) for line in keys_path.read_text().split())
    else:
        keys = {k: secrets.token_hex(32) for k in KEY_VARS}
        keys["SECASSESS_MASTER_KEY"] = secrets.token_hex(32)
        keys_path.write_text("\n".join(f"{k}={v}" for k, v in keys.items()) + "\n")
    os.environ.update(keys)
    os.environ["SECASSESS_BROWSER_DRIVER"] = "playwright"

    fixture, _ = create_demo_app()
    server = uvicorn.Server(uvicorn.Config(fixture, host="127.0.0.1", port=0,
                                           log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    base = f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"

    plat = build_platform(database_url=f"sqlite:///{Path(args.db).resolve().as_posix()}",
                          config=PolicyConfig(workers_enabled=True))
    c = TestClient(create_app(platform=plat))

    def reg(email: str) -> dict[str, str]:
        r = c.post("/api/v1/auth/register", json={
            "email": email, "display_name": email.split("@")[0], "password": "DemoPass123!"})
        if r.status_code != 201:
            r = c.post("/api/v1/auth/login", json={"email": email, "password": "DemoPass123!"})
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    admin = reg("admin@demo.test")
    # Registration is closed after the bootstrap admin (ADR-049): the admin creates users.
    c.post("/api/v1/admin/users", headers=admin, json={
        "email": "analyst@demo.test", "display_name": "analyst", "password": "DemoPass123!",
        "roles": ["analyst"]})
    analyst = reg("analyst@demo.test")
    pid = c.post("/api/v1/projects", headers=admin, json={"name": "Acme demo (lab)"}).json()["id"]
    c.post(f"/api/v1/projects/{pid}/members", headers=admin,
           json={"email": "analyst@demo.test", "roles": ["analyst"]})
    eid = c.post(f"/api/v1/projects/{pid}/engagements", headers=admin, json={
        "name": "Acme Demo Portal", "target_url": base + "/",
        "authorization_reference": "LAB-FIXTURE-001", "environment": "isolated_lab",
        "lab_hosts": ["127.0.0.1"], "exclusions": [base + "/admin"],
        "task_categories": ["inventory", "analyst_mapping"],
        "budget": {"max_requests": 1000, "max_wall_seconds": 36000},
    }).json()["id"]
    for cap in ("inventory.import", "mapping.browser_snapshot"):
        c.post(f"/api/v1/admin/capabilities/{cap}/enable", headers=admin)
    c.post(f"/api/v1/projects/{pid}/engagements/{eid}/recon/imports", headers=analyst, json={
        "origin": "lab_fixture", "source_label": "demo_fixture", "format": "lines",
        "modules": ["domain_inventory", "content_endpoints"],
        "content": "\n".join(base + p for p in ("/robots.txt", "/api/limited", "/admin")),
    })

    def session(role: str) -> str:
        sr = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/browser/session-requests",
                    headers=analyst, json={"start_url": base + "/", "role_label": role,
                                           "extra_auth_paths": ["/mfa"]}).json()
        sp = f"/api/v1/projects/{pid}/browser/session-requests/{sr['request_id']}"
        c.post(sp + "/approve", headers=admin)
        return str(c.post(sp + "/open", headers=analyst).json()["session_id"])

    def act(sid: str, op: str, body: dict[str, str] | None = None) -> None:
        c.post(f"/api/v1/projects/{pid}/browser/sessions/{sid}/{op}", headers=analyst,
               json=body)

    for role, user in (("user", "demo-user"), ("admin", "demo-admin")):
        sid = session(role)
        if role == "user":
            for p in ("/", "/docs-page", "/dashboard", "/profile", "/api/v1/items"):
                act(sid, "navigate", {"url": base + p})
        act(sid, "navigate", {"url": base + "/login"})
        act(sid, "fill", {"selector": "#username", "value": user})
        act(sid, "fill", {"selector": "#password", "value": FIXTURE_USERS[user][0]})
        act(sid, "click", {"selector": "#login-submit"})
        act(sid, "fill", {"selector": "#code", "value": MFA_CODE})
        act(sid, "click", {"selector": "#mfa-submit"})
        c.post(f"/api/v1/projects/{pid}/browser/sessions/{sid}/authenticated", headers=analyst)
        for p in ("/dashboard", "/profile", "/whoami", "/api/limited"):
            act(sid, "navigate", {"url": base + p})
        act(sid, "navigate", {"url": base + "/logout"})

    tree = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/mapping/features",
                 headers=analyst).json()
    print("features:", sum(len(x["features"]) for x in tree["categories"]))
    plat.ensure_workspace()
    ws = plat.workspace
    if ws is not None:
        ws.close_all()
        ws._driver.close()
    plat.db.dispose()
    server.should_exit = True
    print(f"Seeded {args.db}. Keys in {args.keys}. Login: analyst@demo.test / DemoPass123!")


if __name__ == "__main__":
    main()
