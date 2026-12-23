"""Phase 6 API: start → awaiting approval → approve/reject → resume; isolation; cancel."""

from __future__ import annotations

import json
from pathlib import Path

from .phase6_support import PAGES
from .test_phase3_api import _bootstrap, _client, _register


def test_orchestrator_api_flow(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    r0 = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/orchestrator/runs",
                headers=analyst, json={"sources": [{
                    "id": "s0", "origin": "lab_fixture", "source_label": "x",
                    "format": "records_json", "content": json.dumps(PAGES)}]})
    assert r0.json()["status"] == "blocked"  # nothing enabled: the import is denied
    assert "capability_not_enabled" in r0.json()["status_reason"]
    for cap in ("inventory.import", "mapping.browser_snapshot"):
        assert c.post(f"/api/v1/admin/capabilities/{cap}/enable",
                      headers=admin).status_code == 200
    base = f"/api/v1/projects/{pid}"
    body = {"sources": [{"id": "s-pages", "origin": "lab_fixture",
                         "source_label": "demo_fixture_export", "format": "records_json",
                         "content": json.dumps(PAGES)}],
            "budget": {"max_follow_ups": 2}}
    r = c.post(f"{base}/engagements/{eid}/orchestrator/runs", headers=analyst, json=body)
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["status"] == "awaiting_approval" and len(run["awaiting_approval"]) == 2
    rid = run["run_id"]
    ids = run["awaiting_approval"]
    # Requester cannot approve; a smuggled extra source field is refused.
    assert c.post(f"{base}/orchestrator/runs/{rid}/approve", headers=analyst,
                  json={"request_id": ids[0]}).status_code == 403
    bad = dict(body, sources=[dict(body["sources"][0], capabilities=["shell"])])
    assert c.post(f"{base}/engagements/{eid}/orchestrator/runs", headers=analyst,
                  json=bad).status_code == 422
    assert c.post(f"{base}/orchestrator/runs/{rid}/approve", headers=admin,
                  json={"request_id": ids[0]}).status_code == 200
    assert c.post(f"{base}/orchestrator/runs/{rid}/reject", headers=admin,
                  json={"request_id": ids[1], "reason": "not today"}).status_code == 200
    v = c.post(f"{base}/orchestrator/runs/{rid}/resume", headers=analyst).json()
    assert v["status"] == "partial"
    assert {f["status"] for f in v["follow_ups"]} == {"approved_for_analyst", "rejected"}
    runs = c.get(f"{base}/engagements/{eid}/orchestrator/runs", headers=analyst).json()
    assert {r["run_id"]: r["status"] for r in runs}[rid] == "partial"
    # Isolation.
    eve = _register(c, "eve@example.com")
    assert c.get(f"{base}/orchestrator/runs/{rid}", headers=eve).status_code == 404
    # Cancellation of a paused run.
    r2 = c.post(f"{base}/engagements/{eid}/orchestrator/runs", headers=analyst,
                json=body).json()
    v2 = c.post(f"{base}/orchestrator/runs/{r2['run_id']}/cancel", headers=analyst).json()
    assert v2["status"] == "cancelled"
