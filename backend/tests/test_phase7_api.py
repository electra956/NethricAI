"""Phase 7 API: wave as an approved action → candidates → independent audit → review."""

from __future__ import annotations

import json
from pathlib import Path

from .phase6_support import API, PAGES
from .phase7_support import CAPTURE
from .test_phase3_api import _bootstrap, _client, _register


def test_review_api_flow(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    base = f"/api/v1/projects/{pid}/engagements/{eid}"
    # Review requires the admin-enabled evidence.review capability (wizard engagements
    # created with task categories inventory+analyst_mapping do not include it).
    r = c.post(base + "/reviews/waves", headers=analyst, json={})
    assert r.status_code == 409 and "capability" in r.json()["error"]["message"]
    for cap in ("inventory.import", "evidence.review"):
        assert c.post(f"/api/v1/admin/capabilities/{cap}/enable", headers=admin).status_code == 200
    for records in (PAGES, API, CAPTURE):
        c.post(base + "/recon/imports", headers=analyst, json={
            "origin": "lab_fixture", "source_label": "lab", "format": "records_json",
            "modules": ["domain_inventory", "http_metadata", "technology_headers",
                        "content_endpoints", "js_api_references", "protective_controls"],
            "content": json.dumps(records)})
    r = c.post(base + "/reviews/waves", headers=analyst, json={})
    assert r.status_code == 409 and "capability_not_in_engagement" in r.json()["error"]["message"]
    eng2 = c.post(f"/api/v1/projects/{pid}/engagements", headers=admin, json={
        "name": "Lab with review", "target_url": "http://127.0.0.1:8765/",
        "authorization_reference": "LAB-FIXTURE-002", "environment": "isolated_lab",
        "lab_hosts": ["127.0.0.1"], "exclusions": ["http://127.0.0.1:8765/admin"],
        "task_categories": ["inventory", "evidence_review"],
        "budget": {"max_requests": 500, "max_wall_seconds": 36000}}).json()["id"]
    base2 = f"/api/v1/projects/{pid}/engagements/{eng2}"
    for records in (PAGES, API, CAPTURE):
        assert c.post(base2 + "/recon/imports", headers=analyst, json={
            "origin": "lab_fixture", "source_label": "lab", "format": "records_json",
            "modules": ["domain_inventory", "http_metadata", "technology_headers",
                        "content_endpoints", "js_api_references", "protective_controls"],
            "content": json.dumps(records)}).status_code == 200
    out = c.post(base2 + "/reviews/waves", headers=analyst, json={"max_parallel": 3})
    assert out.status_code == 200, out.text
    assert out.json()["candidates_total"] > 0
    findings = c.get(base2 + "/findings", headers=analyst).json()
    auth = next(f for f in findings if "cleartext HTTP" in f["candidate"]["title"])
    cid = auth["candidate"]["id"]
    assert auth["state"] == "verified" and auth["verification"]["passed"]
    fpath = f"/api/v1/projects/{pid}/findings/{cid}"
    # Analysts cannot audit; reviewers must be different people for audit and review.
    assert c.post(fpath + "/audit", headers=analyst, json={
        "verdict": "accept_for_review", "rationale": "looks fine"}).status_code == 403
    assert c.post(fpath + "/review", headers=admin, json={
        "accept": True, "severity": "low", "severity_justification": "x" * 25,
        "rationale": "r"}).status_code == 409  # no audit yet
    assert c.post(fpath + "/audit", headers=admin, json={
        "verdict": "accept_for_review", "rationale": "verified evidence"}).status_code == 200
    assert c.post(fpath + "/review", headers=admin, json={
        "accept": True, "severity": "low", "severity_justification": "x" * 25,
        "rationale": "r"}).status_code == 403  # auditor cannot also review
    # Isolation: a non-member sees nothing.
    eve = _register(c, "eve@example.com")
    assert c.get(fpath, headers=eve).status_code == 404
    assert c.get(base2 + "/findings", headers=eve).status_code == 404
