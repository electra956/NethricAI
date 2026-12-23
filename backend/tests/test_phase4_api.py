"""Phase 4 API: graph, feature tree/detail, corrections, test cases, coverage, isolation."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE

from .test_phase3_api import BASE, _bootstrap, _client, _register


def _browse(c: TestClient, analyst: dict[str, str], admin: dict[str, str], pid: str,
            eid: str) -> None:
    sr = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/browser/session-requests",
                headers=analyst, json={"start_url": BASE + "/", "role_label": "user",
                                       "extra_auth_paths": ["/mfa"]}).json()
    sp = f"/api/v1/projects/{pid}/browser/session-requests/{sr['request_id']}"
    assert c.post(sp + "/approve", headers=admin).status_code == 200
    sid = c.post(sp + "/open", headers=analyst).json()["session_id"]
    s = f"/api/v1/projects/{pid}/browser/sessions/{sid}"
    for path in ("/", "/dashboard", "/login"):
        r = c.post(s + "/navigate", headers=analyst, json={"url": BASE + path})
        assert r.status_code == 200
    c.post(s + "/fill", headers=analyst, json={"selector": "#username", "value": "demo-user"})
    c.post(s + "/fill", headers=analyst,
           json={"selector": "#password", "value": FIXTURE_USERS["demo-user"][0]})
    c.post(s + "/click", headers=analyst, json={"selector": "#login-form button"})
    c.post(s + "/fill", headers=analyst, json={"selector": "#code", "value": MFA_CODE})
    c.post(s + "/click", headers=analyst, json={"selector": "#mfa-form button"})
    c.post(s + "/authenticated", headers=analyst)
    for path in ("/dashboard", "/profile", "/api/v1/items"):
        c.post(s + "/navigate", headers=analyst, json={"url": BASE + path})


def test_mapping_and_coverage_api(tmp_path: Path) -> None:
    _plat, c, state = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    c.post("/api/v1/admin/capabilities/mapping.browser_snapshot/enable", headers=admin)
    _browse(c, analyst, admin, pid, eid)
    base = f"/api/v1/projects/{pid}/engagements/{eid}"

    g = c.get(base + "/mapping/graph", headers=analyst).json()
    assert g["nodes"] and g["edges"] and len(g["digest"]) == 64 and "basis_note" in g
    assert {n["basis"] for n in g["nodes"]} >= {"observed", "inferred"}

    tree = c.get(base + "/mapping/features", headers=analyst).json()
    cats = {cat["category"]: cat["features"] for cat in tree["categories"]}
    login = next(f for f in cats["Authentication"] if f["label"] == "Login")
    assert login["coverage_state"] == "not_assessed"
    assert tree["coverage"]["coverage"]["numerator"] == 0

    detail = c.get(base + f"/mapping/features/{login['id']}", headers=analyst).json()
    assert [e["label"] for e in detail["endpoints"]] == ["/login"]
    assert detail["roles"] and detail["evidence_ids"] and detail["auth_requirements"]
    assert detail["test_cases"] and all(t["effective_state"] == "not_assessed"
                                         for t in detail["test_cases"])
    assert c.get(base + "/mapping/features/n_nope", headers=analyst).status_code == 404

    # Corrections: analysts only, validated, listed.
    r = c.post(base + "/mapping/corrections", headers=analyst, json={
        "kind": "rename_feature", "target_id": login["id"], "value": "Sign-in",
        "reason": "client terminology"})
    assert r.status_code == 201, r.text
    r = c.post(base + "/mapping/corrections", headers=analyst, json={
        "kind": "set_feature_type", "target_id": login["id"], "value": "not_a_type",
        "reason": "bad"})
    assert r.status_code == 422
    assert len(c.get(base + "/mapping/corrections", headers=analyst).json()) == 1
    detail = c.get(base + f"/mapping/features/{login['id']}", headers=analyst).json()
    assert detail["label"] == "Sign-in" and detail["basis"] == "analyst"

    cases = c.get("/api/v1/testcases", headers=analyst).json()
    assert cases["version"] == "1.0.0" and len(cases["test_cases"]) == 31
    assert c.get("/api/v1/testcases/TC-AUTH-002", headers=analyst).json()["cwe"] == ["CWE-307"]

    # Coverage transitions through the API: approval needs a different approver.
    cov = base + f"/coverage/{login['id']}/TC-AUTH-002"
    assert c.post(cov, headers=analyst, json={"state": "passed", "reason": "x",
                                              "evidence_ids": []}).status_code == 422
    assert c.post(cov, headers=analyst, json={"state": "planned"}).status_code == 200
    assert c.post(cov, headers=analyst, json={"state": "pending_approval"}).status_code == 200
    assert c.post(cov, headers=analyst, json={"state": "in_progress"}).status_code == 403
    assert c.post(cov, headers=admin, json={"state": "in_progress"}).status_code == 200
    ev = detail["evidence_ids"][0]
    r = c.post(cov, headers=analyst, json={"state": "passed", "reason": "429 after 5 tries",
                                           "evidence_ids": [ev]})
    assert r.status_code == 200, r.text
    hist = c.get(cov + "/history", headers=analyst).json()
    assert [h["state"] for h in hist] == ["planned", "pending_approval", "in_progress", "passed"]
    matrix = c.get(base + "/coverage", headers=analyst).json()
    assert matrix["summary"]["by_state"]["passed"] == 1
    assert matrix["summary"]["coverage"]["numerator"] == 1
    assert "definitions" in matrix["summary"]

    # A non-member sees nothing.
    outsider = _register(c, "dave@example.com")
    for url in (base + "/mapping/graph", base + "/mapping/features", base + "/coverage",
                base + f"/mapping/features/{login['id']}"):
        assert c.get(url, headers=outsider).status_code == 404
    assert c.post(cov, headers=outsider, json={"state": "planned"}).status_code == 404

    # No secrets in mapping/coverage responses.
    blob = (c.get(base + "/mapping/graph", headers=analyst).text
            + c.get(base + "/coverage", headers=analyst).text)
    for secret in [*state.issued_tokens, FIXTURE_USERS["demo-user"][0], MFA_CODE]:
        assert secret not in blob
