"""Phase 3 API: enablement, recon imports, browser workspace, isolation, tamper, restart."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from secassess.api.app import create_app
from secassess.api.platform import build_platform
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.policy.service import PolicyConfig
from secassess.storage.orm import EvidenceBlobRow, ReconObservationRow

from .phase3_support import FakeDriver

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
RECORDS = json.dumps({"records": [
    {"type": "domain", "name": "127.0.0.1"},
    {"type": "domain", "name": "shadow.acme-demo.test"},
    {"type": "endpoint", "url": f"{BASE}/api/v1/items"},
    {"type": "endpoint", "url": f"{BASE}/admin/settings"},
]})


def _client(tmp_path: Path, *, workers: bool = True, driver: bool = True,
            db: str = "p3.db") -> tuple[Any, TestClient, Any]:
    fixture_app, state = create_demo_app()
    plat = build_platform(
        database_url=f"sqlite:///{(tmp_path / db).as_posix()}",
        config=PolicyConfig(workers_enabled=workers),
        browser_driver_factory=(lambda: FakeDriver(fixture_app)) if driver else None,
    )
    return plat, TestClient(create_app(platform=plat)), state


def _register(c: TestClient, email: str) -> dict[str, str]:
    r = c.post("/api/v1/auth/register",
               json={"email": email, "display_name": email.split("@")[0],
                     "password": "StrongPass123!"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _bootstrap(c: TestClient) -> tuple[dict[str, str], dict[str, str], str, str]:
    admin = _register(c, "admin@example.com")
    analyst = _register(c, "bob@example.com")
    pid = c.post("/api/v1/projects", headers=admin, json={"name": "Lab"}).json()["id"]
    r = c.post(f"/api/v1/projects/{pid}/members", headers=admin,
               json={"email": "bob@example.com", "roles": ["analyst"]})
    assert r.status_code == 201, r.text
    r = c.post(f"/api/v1/projects/{pid}/engagements", headers=admin, json={
        "name": "Demo fixture", "target_url": BASE + "/",
        "authorization_reference": "LAB-FIXTURE-001", "environment": "isolated_lab",
        "lab_hosts": ["127.0.0.1"], "exclusions": [BASE + "/admin"],
        "task_categories": ["inventory", "analyst_mapping"],
        "budget": {"max_requests": 500, "max_wall_seconds": 36000},
    })
    assert r.status_code == 201, r.text
    return admin, analyst, pid, r.json()["id"]


def _import(c: TestClient, h: dict[str, str], pid: str, eid: str) -> Any:
    return c.post(f"/api/v1/projects/{pid}/engagements/{eid}/recon/imports", headers=h, json={
        "origin": "lab_fixture", "source_label": "demo_fixture", "format": "records_json",
        "modules": ["domain_inventory", "content_endpoints"], "content": RECORDS,
    })


def test_shipped_defaults_deny(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path, workers=False, driver=False)
    admin, analyst, pid, eid = _bootstrap(c)
    assert c.post("/api/v1/admin/capabilities/inventory.import/enable",
                  headers=admin).status_code == 200
    r = _import(c, analyst, pid, eid)
    assert r.status_code == 409 and "workers_disabled" in r.json()["error"]["message"]
    r = c.post("/api/v1/admin/capabilities/mapping.browser_snapshot/enable", headers=admin)
    assert r.status_code == 409  # no browser driver configured
    r = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/browser/session-requests",
               headers=analyst, json={"start_url": BASE + "/", "role_label": "user"})
    assert r.status_code == 503


def test_enablement_import_observations_and_isolation(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    r = _import(c, analyst, pid, eid)
    assert r.status_code == 409 and "capability_not_enabled" in r.json()["error"]["message"]
    assert c.post("/api/v1/admin/capabilities/inventory.import/enable",
                  headers=analyst).status_code == 403
    assert c.post("/api/v1/admin/capabilities/mapping.http_fetch/enable",
                  headers=admin).status_code == 409  # no handler implemented
    assert c.post("/api/v1/admin/capabilities/inventory.import/enable",
                  headers=admin).status_code == 200

    r = _import(c, analyst, pid, eid)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "completed" and body["evidence_id"]
    obs = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/recon/observations",
                headers=analyst).json()
    by = {o["subject"]: o for o in obs}
    assert by["127.0.0.1"]["scope_status"] == "in_scope"
    assert by["shadow.acme-demo.test"]["scope_status"] == "boundary_denied"
    assert by[f"GET {BASE}/admin/settings"]["scope_status"] == "excluded"
    assert all(o["authorized_target"] is False for o in obs)
    only_excluded = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/recon/observations",
                          params={"scope_status": "excluded"}, headers=analyst).json()
    assert {o["scope_status"] for o in only_excluded} == {"excluded"}
    v = c.get(f"/api/v1/projects/{pid}/recon/observations/{obs[0]['id']}/verify",
              headers=analyst).json()
    assert v["ok"] and v["audit_chain_ok"] and "byte integrity" in v["integrity_note"]
    ev = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/evidence", headers=analyst).json()
    assert ev and ev[0]["provenance"]["capability_id"] == "inventory.import"

    # A non-member sees nothing (404, no existence leak).
    outsider = _register(c, "carol@example.com")
    for url in (f"/api/v1/projects/{pid}/engagements/{eid}/recon/observations",
                f"/api/v1/projects/{pid}/recon/observations/{obs[0]['id']}/verify",
                f"/api/v1/projects/{pid}/browser/sessions"):
        assert c.get(url, headers=outsider).status_code == 404
    assert _import(c, outsider, pid, eid).status_code == 404
    assert c.get("/api/v1/recon/modules", headers=analyst).json()["modules"]


def test_browser_workspace_api_flow(tmp_path: Path) -> None:
    plat, c, state = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    assert c.post("/api/v1/admin/capabilities/mapping.browser_snapshot/enable",
                  headers=admin).status_code == 200
    cred = c.post(f"/api/v1/projects/{pid}/browser/credentials", headers=analyst,
                  json={"label": "role:user", "value": FIXTURE_USERS["demo-user"][0]})
    assert cred.status_code == 201
    assert FIXTURE_USERS["demo-user"][0] not in cred.text
    ref = cred.json()["ref_id"]

    sr = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/browser/session-requests",
                headers=analyst, json={"start_url": BASE + "/", "role_label": "user",
                                       "extra_auth_paths": ["/mfa"]})
    assert sr.status_code == 201, sr.text
    rid = sr.json()["request_id"]
    sp = f"/api/v1/projects/{pid}/browser/session-requests/{rid}"
    assert c.post(sp + "/open", headers=analyst).status_code == 409  # approval required
    assert c.post(sp + "/approve", headers=analyst).status_code == 403  # no self-approval
    assert c.post(sp + "/approve", headers=admin).status_code == 200
    assert c.post(sp + "/open", headers=admin).status_code == 403  # only the requester
    opened = c.post(sp + "/open", headers=analyst)
    assert opened.status_code == 200, opened.text
    sid = opened.json()["session_id"]
    s = f"/api/v1/projects/{pid}/browser/sessions/{sid}"

    r = c.post(s + "/navigate", headers=analyst, json={"url": BASE + "/login"})
    assert r.status_code == 200
    assert c.post(s + "/fill", headers=analyst,
                  json={"selector": "#username", "value": "demo-user"}).status_code == 200
    assert c.post(s + "/fill", headers=analyst,
                  json={"selector": "#password", "secret_ref_id": ref}).status_code == 200
    assert c.post(s + "/click", headers=analyst,
                  json={"selector": "#login-form button"}).status_code == 200
    assert c.post(s + "/fill", headers=analyst,
                  json={"selector": "#code", "value": MFA_CODE}).status_code == 200
    r = c.post(s + "/click", headers=analyst, json={"selector": "#mfa-form button"})
    assert r.json()["navigation"]["title"] == "Dashboard"
    assert c.post(s + "/authenticated", headers=analyst).json()["auth_state"] == "authenticated"

    r = c.post(s + "/navigate", headers=analyst, json={"url": BASE + "/admin"})
    assert r.status_code == 403 and "target_excluded" in r.json()["error"]["message"]
    r = c.post(s + "/navigate", headers=analyst, json={"url": BASE + "/go?to=http://evil.example/"})
    assert r.status_code == 200
    assert any(q["outcome"] == "blocked" for q in r.json()["requests"])
    assert c.post(s + "/navigate", headers=admin, json={"url": BASE + "/"}).status_code == 403
    sessions = c.get(f"/api/v1/projects/{pid}/browser/sessions", headers=analyst).json()
    assert sessions[0]["requests_blocked"] >= 2

    assert c.post(s + "/logout", headers=analyst).json()["status"] == "revoked"
    assert c.post(s + "/navigate", headers=analyst, json={"url": BASE + "/"}).status_code == 409

    # Secrets never leave the backend: audit API, events and observations are clean.
    audit = c.get(f"/api/v1/projects/{pid}/audit", headers=admin).text
    obs = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/recon/observations",
                headers=analyst).text
    events = c.get(f"/api/v1/projects/{pid}/events", headers=analyst).text
    tokens = [*state.issued_tokens, *state_tokens(plat)]
    assert tokens  # the fixture really issued session tokens during the flow
    for secret in [FIXTURE_USERS["demo-user"][0], MFA_CODE, *tokens]:
        assert secret not in audit and secret not in obs and secret not in events
    assert json.loads(audit)["chain_verified"]


def state_tokens(plat: Any) -> list[str]:
    ws = plat.workspace
    assert ws is not None
    tokens: list[str] = []
    for ctx in ws._driver.contexts:  # cookie jars of the (closed) fake contexts
        tokens += [str(v) for v in ctx.client.cookies.values()]
    return tokens


def test_tampering_detected_and_persistence_across_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
                "SECASSESS_AUTH_KEY"):
        monkeypatch.setenv(var, secrets.token_hex(32))
    plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    c.post("/api/v1/admin/capabilities/inventory.import/enable", headers=admin)
    body = _import(c, analyst, pid, eid).json()
    oid, other = body["observation_ids"][0], body["observation_ids"][1]
    plat.db.dispose()

    # Restart: observations, evidence and anchors survive and still verify.
    plat2, c2, _ = _client(tmp_path)
    v = c2.get(f"/api/v1/projects/{pid}/recon/observations/{oid}/verify", headers=analyst)
    assert v.status_code == 200 and v.json()["ok"], v.text
    # Enablement is not persisted: after restart imports fail closed until re-enabled.
    r = _import(c2, analyst, pid, eid)
    assert r.status_code == 409 and "capability_not_enabled" in r.json()["error"]["message"]

    # Tamper with an observation row directly in the database.
    with plat2.db.session() as sess:
        row = sess.get(ReconObservationRow, oid)
        assert row is not None
        rec = dict(row.record_json)
        rec["subject"] = "tampered.example"
        sess.execute(update(ReconObservationRow).where(ReconObservationRow.id == oid)
                     .values(record_json=rec))
    v = c2.get(f"/api/v1/projects/{pid}/recon/observations/{oid}/verify", headers=analyst).json()
    assert not v["ok"] and v["problems"]

    # Tamper with evidence bytes.
    with plat2.db.session() as sess:
        sess.execute(update(EvidenceBlobRow).values(data=b"tampered"))
    v = c2.get(f"/api/v1/projects/{pid}/recon/observations/{other}/verify",
               headers=analyst).json()
    assert not v["ok"] and any("bytes do not match" in p for p in v["problems"])
    plat2.db.dispose()
