"""Phase 9: exhaustive cross-project isolation sweep over every project-scoped route.

The victim project is populated through the real demo workflow (engagement, observations,
evidence, sessions, runs, candidates, findings, reports). An authenticated outsider with
their own project calls *every* route that takes a ``{project_id}``, using the victim's
real identifiers. No call may succeed (2xx) or crash (5xx).
"""

from __future__ import annotations

import re
import secrets
from collections import Counter
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from secassess.api.app import create_app
from secassess.api.platform import build_platform
from secassess.labs.demo_fixture import create_demo_app
from secassess.labs.demo_workflow import PASSWORD, run_demo
from secassess.policy.service import PolicyConfig

from .phase3_support import FakeDriver

KEYS = ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
        "SECASSESS_AUTH_KEY", "SECASSESS_MASTER_KEY")


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Any:
    with pytest.MonkeyPatch.context() as mp:
        for k in KEYS:
            mp.setenv(k, secrets.token_hex(32))
        tmp = tmp_path_factory.mktemp("iso")
        fixture_app, state = create_demo_app()
        plat = build_platform(database_url=f"sqlite:///{(tmp / 'iso.db').as_posix()}",
                              config=PolicyConfig(workers_enabled=True),
                              browser_driver_factory=lambda: FakeDriver(fixture_app),
                              checkpoint_path=str(tmp / "ck.db"))
        out = run_demo(platform=plat, fixture_state=state, workdir=tmp / "out")
        c = TestClient(create_app(platform=plat))
        admin = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
            "email": "admin@demo.test", "password": PASSWORD}).json()["access_token"]}
        assert c.post("/api/v1/admin/users", headers=admin, json={
            "email": "mallory@demo.test", "display_name": "mallory", "password": PASSWORD,
            "roles": ["analyst", "reviewer", "action_approver", "engagement_approver"]},
        ).status_code == 201
        mallory = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
            "email": "mallory@demo.test", "password": PASSWORD}).json()["access_token"]}
        own = c.post("/api/v1/projects", headers=mallory, json={"name": "Mallory's"}).json()
        pid, eid = out["project_id"], out["engagement_id"]
        ana = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
            "email": "ana@demo.test", "password": PASSWORD}).json()["access_token"]}
        eb = f"/api/v1/projects/{pid}/engagements/{eid}"
        ids = {
            "project_id": pid, "engagement_id": eid,
            "candidate_id": c.get(eb + "/findings", headers=ana).json()[0]["candidate"]["id"],
            "report_id": out["report"]["id"],
            "run_id": c.get(eb + "/orchestrator/runs", headers=ana).json()[0]["run_id"],
            "observation_id": c.get(eb + "/recon/observations", headers=ana).json()[0]["id"],
            "feature_id": c.get(eb + "/mapping/features", headers=ana).json()
            ["categories"][0]["features"][0]["id"],
            "test_case_id": "TC-AUTH-001",
            "session_id": out["overview"]["sessions"][0]["session_id"]
            if out["overview"]["sessions"] else "bws_x",
        }
        yield {"plat": plat, "c": c, "mallory": mallory, "ana": ana, "ids": ids,
               "own": own["id"]}


def _fill(path: str, ids: dict[str, str]) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: ids.get(m.group(1), "zz_" + m.group(1)), path)


def test_every_project_scoped_route_denies_outsiders(world: Any) -> None:
    c: TestClient = world["c"]
    routes = [r for r in c.app.routes  # type: ignore[attr-defined]
              if isinstance(r, APIRoute) and "{project_id}" in r.path]
    assert len(routes) >= 60, len(routes)  # the sweep really covers the API surface
    checked, leaks, statuses = 0, [], Counter()
    for r in routes:
        url = _fill(r.path, world["ids"])
        for method in sorted(r.methods - {"HEAD", "OPTIONS"}):
            resp = c.request(method, url, headers=world["mallory"],
                             json={} if method in {"POST", "PATCH", "PUT"} else None)
            checked += 1
            statuses[resp.status_code] += 1
            if resp.status_code < 300 or resp.status_code >= 500:
                leaks.append((method, r.path, resp.status_code))
    print("isolation sweep:", checked, "calls", dict(statuses))
    assert not leaks, leaks
    assert checked >= 60
    # Most refusals must come from the authorization layer (403/404), not just from body
    # validation (422), so the sweep exercises the project boundary itself.
    # The structural project guard runs before body validation: every refusal is a 404
    # from the authorization layer, never a 422 that skipped the project check.
    assert set(statuses) == {404}, statuses
    assert c.app.state.project_guarded_routes == len(routes)  # type: ignore[attr-defined]


def test_the_victim_can_still_use_the_same_routes(world: Any) -> None:
    """Control: the sweep is meaningful because the owner's member gets 200 on reads."""
    c: TestClient = world["c"]
    ids = world["ids"]
    for path in ("/api/v1/projects/{project_id}",
                 "/api/v1/projects/{project_id}/engagements/{engagement_id}/findings",
                 "/api/v1/projects/{project_id}/reports/{report_id}/validate",
                 "/api/v1/projects/{project_id}/audit"):
        assert c.get(_fill(path, ids), headers=world["ana"]).status_code == 200, path


def test_outsider_cannot_reach_victim_knowledge_or_memory(world: Any) -> None:
    c: TestClient = world["c"]
    ana, mal = world["ana"], world["mallory"]
    cols = c.get("/api/v1/knowledge/collections", headers=ana).json()
    victim_cols = [x for x in cols if x.get("project_id") == world["ids"]["project_id"]]
    assert victim_cols
    mine = {x["id"] for x in c.get("/api/v1/knowledge/collections", headers=mal).json()}
    assert not mine & {x["id"] for x in victim_cols}
    col = victim_cols[0]["id"]
    docs = c.get(f"/api/v1/knowledge/collections/{col}/documents", headers=ana).json()
    assert c.get(f"/api/v1/knowledge/collections/{col}/documents",
                 headers=mal).status_code in {403, 404}
    if docs:
        assert c.get(f"/api/v1/knowledge/documents/{docs[0]['id']}",
                     headers=mal).status_code in {403, 404}
    # Control: the owner's analyst finds the document; the outsider finds nothing of it.
    own_hits = c.post("/api/v1/knowledge/search", headers=ana,
                      json={"query": "credentials in transit"})
    assert own_hits.status_code == 200 and own_hits.json()["hits"]
    hits = c.post("/api/v1/knowledge/search", headers=mal,
                  json={"query": "credentials in transit"})
    assert hits.status_code == 200, hits.text
    assert "Authentication and configuration checklist" not in hits.text
    assert not any(h.get("collection_id") in {x["id"] for x in victim_cols}
               for h in hits.json()["hits"])
