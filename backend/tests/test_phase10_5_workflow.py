"""Phase 10.5: live workflow visualization events, SSE stream, pause/resume and isolation.

Every assertion runs against real execution: a real orchestrator run, a real specialist
review wave and the real audit log. Nothing is simulated.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.workflow import AgentStatus
from secassess.orchestrator.engine import OrchestratorPermissionError
from secassess.workflow.catalog import SPECIALIST_INFO, all_nodes, edges
from secassess.workflow.events import Draft, node_agent

from .phase6_support import API, PAGES
from .phase7_support import CAPTURE
from .test_phase3_api import _bootstrap, _client, _register

MODULES = ["domain_inventory", "http_metadata", "technology_headers", "content_endpoints",
           "js_api_references", "protective_controls"]


def _run_body(records: Any = PAGES, follow_ups: int = 2) -> dict[str, Any]:
    return {"sources": [{"id": "s-pages", "origin": "lab_fixture",
                         "source_label": "demo_fixture_export", "format": "records_json",
                         "content": json.dumps(records)}],
            "budget": {"max_follow_ups": follow_ups}}


def _events(c: TestClient, h: dict[str, str], pid: str, eid: str,
            **params: Any) -> list[dict[str, Any]]:
    r = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/workflow/events", headers=h,
              params=params)
    assert r.status_code == 200, r.text
    return list(r.json())


def _enable(c: TestClient, admin: dict[str, str], *caps: str) -> None:
    for cap in caps:
        assert c.post(f"/api/v1/admin/capabilities/{cap}/enable",
                      headers=admin).status_code == 200


def _review_engagement(c: TestClient, admin: dict[str, str], analyst: dict[str, str],
                       pid: str) -> str:
    eid = c.post(f"/api/v1/projects/{pid}/engagements", headers=admin, json={
        "name": "Lab with review", "target_url": "http://127.0.0.1:8765/",
        "authorization_reference": "LAB-FIXTURE-002", "environment": "isolated_lab",
        "lab_hosts": ["127.0.0.1"], "exclusions": ["http://127.0.0.1:8765/admin"],
        "task_categories": ["inventory", "evidence_review"],
        "budget": {"max_requests": 500, "max_wall_seconds": 36000}}).json()["id"]
    for records in (PAGES, API, CAPTURE):
        assert c.post(f"/api/v1/projects/{pid}/engagements/{eid}/recon/imports",
                      headers=analyst, json={
                          "origin": "lab_fixture", "source_label": "lab",
                          "format": "records_json", "modules": MODULES,
                          "content": json.dumps(records)}).status_code == 200
    return str(eid)


# ----------------------------------------------------------------- catalog
def test_catalog_covers_every_implemented_agent_and_graph_node() -> None:
    ids = {n.id for n in all_nodes()}
    for d in SPECIALIST_INFO:
        assert f"specialist.{d.value}" in ids
    assert len([n for n in all_nodes() if n.group == "specialist"]) == 11
    for node in ("validate_scope", "plan", "inventory", "normalize", "map_features",
                 "retrieve_knowledge", "recommend_tests", "policy_review",
                 "await_approvals", "evaluate_observations", "identify_gaps"):
        assert node_agent(node) in ids
    for e in edges():
        assert e.source in ids and e.target in ids
    # No invented agents: XSS/SQLi/SSRF map to the real input-handling reviewers.
    assert not any("xss" in i or "sqli" in i or "ssrf" in i for i in ids)


def test_architecture_reports_runtime_maturity(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path, driver=False)
    admin, analyst, pid, eid = _bootstrap(c)
    url = f"/api/v1/projects/{pid}/engagements/{eid}/workflow/architecture"
    arch = c.get(url, headers=analyst).json()
    nodes = {n["id"]: n for n in arch["nodes"]}
    assert nodes["browser"]["maturity"] == "unavailable"  # no driver configured
    assert nodes["model_gateway"]["maturity"] == "experimental"
    assert nodes["dispatch"]["maturity"] == "disabled"  # evidence.review not enabled
    assert nodes["model_gateway"]["model"] == "No model configured for this project"
    assert all("rule-based" in n["model"] for k, n in nodes.items() if k != "model_gateway")
    assert arch["lab_validation"]["active_validation_enabled"] is False
    _enable(c, admin, "evidence.review")
    nodes = {n["id"]: n for n in c.get(url, headers=analyst).json()["nodes"]}
    assert nodes["dispatch"]["maturity"] == "operational"
    assert nodes["specialist.server_input"]["produces_candidates"] is False


# ------------------------------------------------------ orchestrator events
def test_real_run_drives_node_status_and_recovery_state(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    _enable(c, admin, "inventory.import", "mapping.browser_snapshot")
    r = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/orchestrator/runs",
               headers=analyst, json=_run_body())
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["status"] == "awaiting_approval"
    evs = _events(c, analyst, pid, eid)
    seqs = [e["seq"] for e in evs]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    mine = [e for e in evs if e["correlation_id"] == run["run_id"]]
    kinds = {(e["agent_id"], e["kind"]) for e in mine}
    for agent in ("scope", "recon", "mapping", "rag", "planning", "governance"):
        assert (agent, "node.started") in kinds, agent
        assert any(e["agent_id"] == agent and e["kind"] in {"node.finished",
                                                            "node.interrupted"}
                   for e in mine), agent
    recon_done = next(e for e in mine if e["agent_id"] == "recon"
                      and e["kind"] == "node.finished")
    assert recon_done["status"] == "completed" and recon_done["duration_ms"] >= 0
    # The import's own audit event lands between node start and finish.
    before = [e for e in evs if e["agent_id"] == "recon" and e["seq"] < recon_done["seq"]]
    assert before[0]["kind"] == "node.started" and before[0]["status"] == "executing"
    assert any(e["kind"] == "audit:recon.import" for e in before)
    assert recon_done["evidence_refs"]  # evidence and decision ids, not content
    # prev_status chains per agent.
    last: dict[str, str] = {}
    for e in evs:
        assert e["prev_status"] == last.get(e["agent_id"])
        last[e["agent_id"]] = e["status"]
    # Orchestrator planned (violet) and is now waiting for a human (amber).
    assert any(e["agent_id"] == "orchestrator" and e["status"] == "planning" for e in mine)
    state = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/workflow/state",
                  headers=analyst).json()
    assert state["agents"]["orchestrator"]["event"]["status"] == "awaiting_approval"
    assert state["agents"]["governance"]["event"]["status"] == "awaiting_approval"
    assert state["last_seq"] == seqs[-1]
    assert state["runs"][0]["run_id"] == run["run_id"]
    # Approval interrupt is visible as analyst-input feedback.
    assert any(e["feedback"] == "analyst_input" for e in mine)
    # Policy decisions arrive through the audit projection.
    assert any(e["source"] == "audit" and e["kind"] == "audit:policy.decision" for e in evs)
    # Catch-up after a cursor returns only newer events.
    assert _events(c, analyst, pid, eid, after=seqs[-2]) == evs[-1:]


def test_denied_import_shows_red_recon_and_blocked_run(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    _admin, analyst, pid, eid = _bootstrap(c)  # nothing enabled: import is denied
    run = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/orchestrator/runs",
                 headers=analyst, json=_run_body()).json()
    assert run["status"] == "blocked"
    state = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/workflow/state",
                  headers=analyst).json()["agents"]
    # The denied import stays visible (error counter + history) even though the
    # normalize step that follows it completes with 0 observations.
    assert state["recon"]["errors"] >= 1
    evs = _events(c, analyst, pid, eid, correlation_id=run["run_id"])
    denied = [e for e in evs if e["agent_id"] == "recon" and e["status"] == "denied"]
    assert denied and denied[0]["error"] and "capability_not_enabled" in denied[0]["error"]
    assert state["orchestrator"]["event"]["status"] == "blocked"
    assert state["governance"]["errors"] >= 1  # the policy DENY stays counted


# --------------------------------------------------------- specialist wave
def test_review_wave_events_show_parallel_specialists(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, _ = _bootstrap(c)
    _enable(c, admin, "inventory.import", "evidence.review")
    eid = _review_engagement(c, admin, analyst, pid)
    out = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/reviews/waves",
                 headers=analyst, json={"max_parallel": 3})
    assert out.status_code == 200, out.text
    wave = out.json()
    evs = _events(c, analyst, pid, eid, correlation_id=wave["wave_id"])
    started = [e for e in evs if e["kind"] == "review.started"]
    finished = [e for e in evs if e["kind"] == "review.task"]
    assert {e["agent_id"] for e in finished} == {f"specialist.{d.value}"
                                                 for d in SPECIALIST_INFO}
    first_finish = min(e["seq"] for e in finished)
    assert len([e for e in started if e["seq"] < first_finish]) >= 2  # parallel level
    for e in finished:
        assert e["status"] in {"completed", "skipped", "failed", "cancelled"}
    gap = next(e for e in finished if e["agent_id"] == "specialist.server_input")
    assert gap["feedback"] == "missing_evidence" and gap["status"] == "completed"
    assert any(e["evidence_refs"] for e in finished)  # candidate ids
    all_evs = _events(c, analyst, pid, eid)
    assert any(e["agent_id"] == "verifier" for e in all_evs)
    assert any(e["agent_id"] == "dispatch" and e["status"] == "completed" for e in all_evs)
    # Sensitive values from the captured traffic never reach workflow telemetry.
    blob = json.dumps(all_evs)
    assert "abc123" not in blob and "Set-Cookie" not in blob


# ------------------------------------------------------------- SSE stream
def test_sse_stream_replays_and_resumes_from_last_event_id(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    _enable(c, admin, "inventory.import", "mapping.browser_snapshot")
    c.post(f"/api/v1/projects/{pid}/engagements/{eid}/orchestrator/runs", headers=analyst,
           json=_run_body())
    last = _events(c, analyst, pid, eid)[-1]["seq"]
    url = f"/api/v1/projects/{pid}/engagements/{eid}/workflow/stream"
    with c.stream("GET", url, headers=analyst, params={"timeout": 1}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        body = "".join(r.iter_text())
    assert "event: workflow" in body and f"id: {last}\n" in body
    datas = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: {")
             and '"seq"' in line]
    assert [d["seq"] for d in datas] == sorted(d["seq"] for d in datas)
    with c.stream("GET", url, headers={**analyst, "Last-Event-ID": str(last)},
                  params={"timeout": 1}) as r:
        resumed = "".join(r.iter_text())
    assert "event: workflow" not in resumed and "event: reconnect" in resumed


# ------------------------------------------------------- isolation / authz
def test_workflow_routes_are_project_isolated(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, _analyst, pid, eid = _bootstrap(c)
    eve = _register(c, "eve@example.com")
    base = f"/api/v1/projects/{pid}/engagements/{eid}/workflow"
    for path in ("/architecture", "/state", "/events", "/stream?timeout=1"):
        assert c.get(base + path, headers=eve).status_code == 404, path
    other = c.post("/api/v1/projects", headers=eve, json={"name": "Eve"}).json()["id"]
    # Eve's own project cannot address an engagement of another project.
    assert c.get(f"/api/v1/projects/{other}/engagements/{eid}/workflow/events",
                 headers=eve).status_code == 404
    assert c.get(base + "/events").status_code in {401, 404}
    del admin


# ------------------------------------------------------------ pause/resume
def test_pause_stops_at_node_boundary_and_resume_continues(tmp_path: Path) -> None:
    plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    _enable(c, admin, "inventory.import", "mapping.browser_snapshot")
    human = Principal(id="u-analyst", kind=PrincipalKind.HUMAN,
                      roles=frozenset({Role.ANALYST}))
    real_import = plat.recon.run_import

    def pausing_import(**kw: Any) -> Any:
        run_id = plat.orchestrator.list_runs(pid, eid)[-1]["run_id"]
        plat.orchestrator.pause(run_id, human)  # an analyst presses Pause mid-run
        return real_import(**kw)

    plat.recon.run_import = pausing_import  # type: ignore[method-assign]
    r = c.post(f"/api/v1/projects/{pid}/engagements/{eid}/orchestrator/runs",
               headers=analyst, json=_run_body())
    plat.recon.run_import = real_import  # type: ignore[method-assign]
    run = r.json()
    assert run["status"] == "paused", run
    rid = run["run_id"]
    base = f"/api/v1/projects/{pid}/orchestrator/runs/{rid}"
    st = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/workflow/state",
               headers=analyst).json()["agents"]["orchestrator"]["event"]
    assert st["status"] == "blocked" and st["label"] == "Paused"
    assert c.post(base + "/pause", headers=analyst).status_code == 409  # not executing
    eve = _register(c, "eve@example.com")
    assert c.post(base + "/pause", headers=eve).status_code == 404
    resumed = c.post(base + "/resume", headers=analyst).json()
    assert resumed["status"] == "awaiting_approval"  # continued to the approval point
    assert c.post(base + "/cancel", headers=analyst).json()["status"] == "cancelled"
    assert c.post(base + "/pause", headers=analyst).status_code == 409  # finished
    agent = Principal(id="agent.x", kind=PrincipalKind.AGENT, roles=frozenset({Role.ANALYST}))
    try:
        plat.orchestrator.pause(rid, agent)
        raise AssertionError("agent principal paused a run")
    except OrchestratorPermissionError:
        pass
    outcomes = [e.outcome for e in plat.audit_log.events()
                if e.action is AuditAction.ORCHESTRATOR_RUN and e.subject_id == rid]
    assert "pause_requested" in outcomes and "paused" in outcomes and "resumed" in outcomes


# ------------------------------------------------- telemetry safety (units)
def test_telemetry_is_redacted_bounded_and_never_breaks_execution(tmp_path: Path) -> None:
    plat, c, _ = _client(tmp_path)
    _admin, analyst, pid, eid = _bootstrap(c)
    ev = plat.workflow_events.emit(Draft(
        agent_id="recon", status=AgentStatus.COMPLETED, label="x" * 200,
        summary="api_key=sk-THISISASECRETVALUE1234 password=hunter2 " + "y" * 900,
        kind="test", source="test", project_id=pid, assessment_id=eid))
    assert ev is not None
    assert "hunter2" not in ev.summary and "THISISASECRET" not in ev.summary
    assert len(ev.summary) <= 400 and len(ev.label) <= 80
    # Unattributable events are dropped silently; failures are counted, never raised.
    assert plat.workflow_events.emit(Draft(
        agent_id="recon", status=AgentStatus.COMPLETED, label="x", summary="y", kind="t",
        source="t", assessment_id="eng_unknown")) is None
    before = plat.audit_log.listener_errors

    def broken(_: Any) -> None:
        raise RuntimeError("listener down")

    plat.audit_log.add_listener(broken)
    plat.audit_log.append(actor=Principal(id="svc.test", kind=PrincipalKind.SYSTEM),
                          action=AuditAction.OPERATIONS, outcome="ok", project_id=pid)
    assert plat.audit_log.listener_errors == before + 1
    assert plat.audit_log.verify_all() == []
    del analyst
