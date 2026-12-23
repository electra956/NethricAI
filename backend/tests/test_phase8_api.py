"""Phase 8 API: role management, report generation authorization, isolation and download."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from secassess.labs.demo_fixture_exports import BASE

from .test_phase3_api import _client, _import, _register


def _setup(tmp: Path, *, reporting: bool = True) -> tuple[Any, TestClient, dict[str, Any]]:
    plat, c, _ = _client(tmp)
    admin = _register(c, "admin@example.com")
    bob = _register(c, "bob@example.com")
    pid = c.post("/api/v1/projects", headers=admin, json={"name": "Lab"}).json()["id"]
    assert c.post(f"/api/v1/projects/{pid}/members", headers=admin,
                  json={"email": "bob@example.com", "roles": ["analyst"]}).status_code == 201
    cats = ["inventory", "analyst_mapping", "evidence_review"] + (["reporting"] if reporting
                                                                   else [])
    r = c.post(f"/api/v1/projects/{pid}/engagements", headers=admin, json={
        "name": "Demo fixture", "target_url": BASE + "/",
        "authorization_reference": "LAB-FIXTURE-001", "environment": "isolated_lab",
        "lab_hosts": ["127.0.0.1"], "task_categories": cats,
        "budget": {"max_requests": 500, "max_wall_seconds": 36000}})
    assert r.status_code == 201, r.text
    eid = r.json()["id"]
    assert c.post("/api/v1/admin/capabilities/inventory.import/enable",
                  headers=admin).status_code == 200
    assert _import(c, bob, pid, eid).status_code == 200
    return plat, c, {"admin": admin, "bob": bob, "pid": pid, "eid": eid}


def test_role_management_is_admin_only_and_audited(tmp_path: Path) -> None:
    plat, c, s = _setup(tmp_path)
    users = c.get("/api/v1/admin/users", headers=s["admin"]).json()
    ids = {u["email"]: u["id"] for u in users}
    assert c.get("/api/v1/admin/users", headers=s["bob"]).status_code == 403
    bob_id, admin_id = ids["bob@example.com"], ids["admin@example.com"]
    assert c.post(f"/api/v1/admin/users/{admin_id}/roles", headers=s["bob"],
                  json={"roles": ["admin"]}).status_code == 403
    assert c.post(f"/api/v1/admin/users/{admin_id}/roles", headers=s["admin"],
                  json={"roles": ["analyst"]}).status_code == 403  # no self-change
    assert c.post("/api/v1/admin/users/usr_missing/roles", headers=s["admin"],
                  json={"roles": ["analyst"]}).status_code == 404
    assert c.post(f"/api/v1/admin/users/{bob_id}/roles", headers=s["admin"],
                  json={"roles": ["superuser"]}).status_code == 422
    r = c.post(f"/api/v1/admin/users/{bob_id}/roles", headers=s["admin"],
               json={"roles": ["analyst", "reviewer"]})
    assert r.status_code == 200 and sorted(r.json()["roles"]) == ["analyst", "reviewer"]
    ev = [e for e in plat.audit_log.events() if e.outcome == "roles_changed"]
    assert ev and ev[-1].subject_id == bob_id and ev[-1].details["after"] == [
        "analyst", "reviewer"]
    me = c.post("/api/v1/auth/login", json={"email": "bob@example.com",
                                            "password": "StrongPass123!"}).json()
    assert "reviewer" in me["user"]["roles"]


def test_report_requires_enabled_capability_and_approved_category(tmp_path: Path) -> None:
    _plat, c, s = _setup(tmp_path, reporting=False)
    url = f"/api/v1/projects/{s['pid']}/engagements/{s['eid']}/reports"
    r = c.post(url, headers=s["bob"])
    assert r.status_code == 409 and "capability_not_enabled" in r.text
    assert c.post("/api/v1/admin/capabilities/report.docx/enable",
                  headers=s["bob"]).status_code == 403
    assert c.post("/api/v1/admin/capabilities/report.docx/enable",
                  headers=s["admin"]).status_code == 200
    r = c.post(url, headers=s["bob"])  # engagement did not approve the reporting category
    assert r.status_code == 409 and "denied" in r.text
    assert c.get(url, headers=s["bob"]).json() == []


def test_report_generation_download_isolation(tmp_path: Path) -> None:
    plat, c, s = _setup(tmp_path)
    assert c.post("/api/v1/admin/capabilities/report.docx/enable",
                  headers=s["admin"]).status_code == 200
    url = f"/api/v1/projects/{s['pid']}/engagements/{s['eid']}/reports"
    r = c.post(url, headers=s["bob"])
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["findings"] == 0  # nothing reviewed: no findings are invented
    d = c.get(f"/api/v1/projects/{s['pid']}/reports/{rep['id']}/download", headers=s["bob"])
    assert d.status_code == 200
    assert d.headers["content-type"].startswith(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert d.content[:2] == b"PK"  # a zip container (DOCX)
    v = c.get(f"/api/v1/projects/{s['pid']}/reports/{rep['id']}/validate", headers=s["bob"])
    assert v.json()["valid"] is True
    # Another user's project cannot see or fetch the report.
    eve = _register(c, "eve@example.com")
    assert c.get(f"/api/v1/projects/{s['pid']}/reports/{rep['id']}/download",
                 headers=eve).status_code == 404
    assert c.get(url, headers=eve).status_code == 404
    other = c.post("/api/v1/projects", headers=eve, json={"name": "Other"}).json()["id"]
    assert c.get(f"/api/v1/projects/{other}/reports/{rep['id']}/download",
                 headers=eve).status_code == 404
    # Generation is audited with the byte digest; the bytes still match.
    ev = [e for e in plat.audit_log.events() if e.action.value == "report.generated"]
    assert ev and ev[-1].details["sha256"] == rep["sha256"]
    # The overview reports the same counts the dashboard shows.
    ov = c.get(f"/api/v1/projects/{s['pid']}/engagements/{s['eid']}/overview",
               headers=s["bob"]).json()
    assert ov["reports"] == 1 and ov["simulated"] is True


def test_role_revocation_applies_to_existing_tokens(tmp_path: Path) -> None:
    _plat, c, s = _setup(tmp_path)
    ids = {u["email"]: u["id"] for u in c.get("/api/v1/admin/users", headers=s["admin"]).json()}
    bob_id = ids["bob@example.com"]
    # A grant does not widen an existing token: it needs a fresh sign-in.
    assert c.post(f"/api/v1/admin/users/{bob_id}/roles", headers=s["admin"],
                  json={"roles": ["analyst", "admin"]}).status_code == 200
    assert c.get("/api/v1/admin/users", headers=s["bob"]).status_code == 403
    bob2 = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
        "email": "bob@example.com", "password": "StrongPass123!"}).json()["access_token"]}
    assert c.get("/api/v1/admin/users", headers=bob2).status_code == 200
    # Revocation applies to the *existing* token on its next request.
    assert c.post(f"/api/v1/admin/users/{bob_id}/roles", headers=s["admin"],
                  json={"roles": ["analyst"]}).status_code == 200
    assert c.get("/api/v1/admin/users", headers=bob2).status_code == 403
    assert c.post("/api/v1/admin/capabilities/report.docx/enable",
                  headers=bob2).status_code == 403
    url = f"/api/v1/projects/{s['pid']}/engagements/{s['eid']}/recon/observations"
    assert c.get(url, headers=bob2).status_code == 200  # remaining roles still work
