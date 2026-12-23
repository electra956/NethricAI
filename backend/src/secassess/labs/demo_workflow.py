"""End-to-end demo of the approved workflow, driven through the real HTTP API.

project creation → isolated-lab engagement → admin capability enablement → recon import →
analyst-led browser workspace (two test roles, login + MFA, approvals) → application map →
knowledge upload, review and assignment → orchestrator run (follow-up approvals) →
specialist review wave → independent audit → human review → coverage updates → DOCX
report → report validation.

Every step is a real API call made by a distinct person: ``ana`` (analyst), ``aaron``
(action approver), ``admin`` (auditor) and ``rita`` (final reviewer). The browser driver is
injectable: real Chromium for the clean-start demo, an in-process driver in tests. The
target is the deterministic lab fixture on 127.0.0.1:8765 (simulated).
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from secassess.api.app import create_app
from secassess.api.platform import Platform
from secassess.browser.driver import BrowserDriver
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, FixtureState
from secassess.labs.demo_fixture_exports import PAGES

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
PASSWORD = "DemoPass123!"  # noqa: S105 - throwaway local demo accounts, reset each run
CHECKLIST = """# Authentication and configuration checklist

## Credentials in transit
Login and password-reset forms must submit credentials over HTTPS only (CWE-319, A02:2021).

## Session cookies
Session cookies must set Secure, HttpOnly and SameSite (CWE-614, CWE-1004).

## Security headers
Pages showing user data must send a Content-Security-Policy and restrict framing
(CWE-1021, A05:2021).
"""
INVENTORY = "\n".join(BASE + p for p in (
    "/", "/login", "/password/forgot", "/dashboard", "/profile", "/api/v1/items",
    "/api/v1/users/1", "/admin", "/robots.txt", "/waf-test"))


class DemoError(RuntimeError):
    pass


class _Api:
    def __init__(self, client: TestClient) -> None:
        self.c = client
        self.tokens: dict[str, dict[str, str]] = {}
        self.log: list[str] = []
        self.timings: list[tuple[str, float]] = []  # (step, seconds) for evaluations

    def login(self, who: str) -> None:
        r = self.c.post("/api/v1/auth/login", json={"email": f"{who}@demo.test",
                                                    "password": PASSWORD})
        self._ok(r, f"login {who}")
        self.tokens[who] = {"Authorization": f"Bearer {r.json()['access_token']}"}

    def register(self, who: str) -> str:
        """Bootstrap the first admin; later accounts are created by that admin."""
        if not self.tokens:
            r = self.c.post("/api/v1/auth/register", json={
                "email": f"{who}@demo.test", "display_name": who, "password": PASSWORD})
            self._ok(r, f"register {who}")
            self.tokens[who] = {"Authorization": f"Bearer {r.json()['access_token']}"}
            return str(r.json()["user"]["id"])
        uid = self.call("admin", "POST", "/api/v1/admin/users", f"create {who}", {
            "email": f"{who}@demo.test", "display_name": who, "password": PASSWORD,
            "roles": ["analyst"]})["id"]
        self.login(who)
        return str(uid)

    @staticmethod
    def _ok(r: Any, what: str, codes: tuple[int, ...] = (200, 201)) -> None:
        if r.status_code not in codes:
            raise DemoError(f"{what}: HTTP {r.status_code} {r.text[:300]}")

    def call(self, who: str, method: str, path: str, what: str, body: Any = None,
             codes: tuple[int, ...] = (200, 201)) -> Any:
        t0 = time.perf_counter()
        r = self.c.request(method, path, headers=self.tokens[who], json=body)
        self.timings.append((what, time.perf_counter() - t0))
        self._ok(r, what, codes)
        self.log.append(f"{who}: {what}")
        return r.json() if r.headers.get("content-type", "").startswith("application/json") \
            else r.content


def run_demo(*, platform: Platform, fixture_state: FixtureState, workdir: Path,
             driver_factory: Callable[[], BrowserDriver] | None = None) -> dict[str, Any]:
    fixture_state.reset()
    workdir.mkdir(parents=True, exist_ok=True)
    if driver_factory is not None:
        platform.browser_driver_factory = driver_factory
    api = _Api(TestClient(create_app(platform=platform)))
    out: dict[str, Any] = {}

    # 1) People and separation of duties ------------------------------------------
    api.register("admin")  # first user: bootstrap administrator
    ids = {w: api.register(w) for w in ("ana", "aaron", "rita")}
    for who, roles in (("aaron", ["analyst", "action_approver"]),
                       ("rita", ["analyst", "reviewer"])):
        api.call("admin", "POST", f"/api/v1/admin/users/{ids[who]}/roles", f"roles {who}",
                 {"roles": roles})
        api.login(who)  # roles are carried in the session token

    # 2) Project and approved isolated-lab engagement -----------------------------------
    pid = api.call("admin", "POST", "/api/v1/projects", "create project",
                   {"name": "Acme demo assessment (lab)",
                    "description": "Stakeholder demonstration on the isolated lab fixture."})["id"]
    for who in ("ana", "aaron", "rita"):
        api.call("admin", "POST", f"/api/v1/projects/{pid}/members", f"add {who}",
                 {"email": f"{who}@demo.test", "roles": ["analyst"]})
    eid = api.call("admin", "POST", f"/api/v1/projects/{pid}/engagements", "approve engagement", {
        "name": "Acme Demo Portal", "target_url": BASE + "/",
        "authorization_reference": "LAB-DEMO-001 (isolated loopback fixture)",
        "environment": "isolated_lab", "lab_hosts": ["127.0.0.1"],
        "exclusions": [BASE + "/waf-test"],
        "task_categories": ["inventory", "analyst_mapping", "evidence_review", "reporting"],
        "budget": {"max_requests": 2000, "max_wall_seconds": 36000, "max_tasks": 200}})["id"]
    out.update(project_id=pid, engagement_id=eid)
    for cap in ("inventory.import", "mapping.browser_snapshot", "evidence.review",
                "report.docx"):
        api.call("admin", "POST", f"/api/v1/admin/capabilities/{cap}/enable", f"enable {cap}")
    eb = f"/api/v1/projects/{pid}/engagements/{eid}"
    pb = f"/api/v1/projects/{pid}"

    # 3) Recon: approved inventory import ---------------------------------------------
    imp = api.call("ana", "POST", eb + "/recon/imports", "recon import", {
        "origin": "lab_fixture", "source_label": "demo_lab_inventory", "format": "lines",
        "modules": ["domain_inventory", "content_endpoints"], "content": INVENTORY})
    out["recon_import"] = {"status": imp["status"], "observations": len(imp["observation_ids"])}

    # 4) Browser workspace: analyst-led, approved sessions for two test roles -----------
    cred = {u: api.call("ana", "POST", pb + "/browser/credentials", f"vault {u}",
                        {"label": f"role:{u}", "value": FIXTURE_USERS[u][0]})["ref_id"]
            for u in ("demo-user", "demo-admin")}

    def session(role: str) -> str:
        sr = api.call("ana", "POST", eb + "/browser/session-requests", f"request {role}",
                      {"start_url": BASE + "/", "role_label": role,
                       "extra_auth_paths": ["/mfa"]})
        sp = f"{pb}/browser/session-requests/{sr['request_id']}"
        api.call("aaron", "POST", sp + "/approve", f"approve {role} session")
        return str(api.call("ana", "POST", sp + "/open", f"open {role} session")["session_id"])

    def act(sid: str, op: str, body: dict[str, Any] | None = None) -> Any:
        return api.call("ana", "POST", f"{pb}/browser/sessions/{sid}/{op}", f"{op}", body)

    def login(sid: str, user: str) -> None:
        act(sid, "navigate", {"url": BASE + "/login"})
        act(sid, "fill", {"selector": "#username", "value": user})
        act(sid, "fill", {"selector": "#password", "secret_ref_id": cred[user]})
        act(sid, "click", {"selector": "#login-form button"})
        act(sid, "fill", {"selector": "#code", "value": MFA_CODE})
        act(sid, "click", {"selector": "#mfa-form button"})
        act(sid, "authenticated")

    sid = session("user")
    for path in ("/", "/password/forgot", "/password/reset", "/dashboard", "/profile",
                 "/api/v1/items"):
        act(sid, "navigate", {"url": BASE + path})  # anonymous probes
    login(sid, "demo-user")
    blocked = []
    for path in ("/dashboard", "/profile", "/api/v1/items", "/api/v1/users/1",
                 "/api/v1/users/2", "/admin"):
        act(sid, "navigate", {"url": BASE + path})
    nav = act(sid, "navigate", {"url": BASE + "/go?to=https://external.example/"})
    blocked += [q["block_reason"] for q in nav["requests"] if q["outcome"] == "blocked"]
    act(sid, "navigate", {"url": BASE + "/logout"})
    sid2 = session("admin")
    login(sid2, "demo-admin")
    for path in ("/admin", "/admin/users", "/api/v1/users/1"):
        act(sid2, "navigate", {"url": BASE + path})
    act(sid2, "logout")
    out["browser"] = {"sessions": 2, "blocked_out_of_scope": blocked}

    # 5) Application map ------------------------------------------------------------
    tree = api.call("ana", "GET", eb + "/mapping/features", "feature tree")
    out["features"] = sorted(f["label"] for c in tree["categories"] for f in c["features"])

    # 6) Knowledge: upload → independent approval → reviewed relationships → assignment --
    col = api.call("ana", "POST", "/api/v1/knowledge/collections", "create collection",
                   {"name": "Demo references", "visibility": "project", "project_id": pid})["id"]
    doc = api.call("ana", "POST", f"/api/v1/knowledge/collections/{col}/documents",
                   "upload checklist", {
                       "title": "Authentication and configuration checklist",
                       "source_type": "checklist", "declared_format": "text/markdown",
                       "content_base64": base64.b64encode(CHECKLIST.encode()).decode()})
    api.call("rita", "POST", f"/api/v1/knowledge/documents/{doc['document']['id']}/approve",
             "approve document")
    for e in api.call("rita", "GET", "/api/v1/knowledge/graph/candidates", "kg candidates"):
        api.call("rita", "POST", f"/api/v1/knowledge/graph/edges/{e['id']}/review",
                 "review relationship", {"approve": True})
    for agent in ("agent.orchestrator", "agent.review.authentication",
                  "agent.review.configuration", "agent.review.session"):
        api.call("ana", "POST", f"/api/v1/knowledge/collections/{col}/assignments",
                 f"assign {agent}", {"agent_id": agent, "project_id": pid})

    # 7) Orchestrator: knowledge-guided plan, human approvals at the interrupt -----------
    run = api.call("ana", "POST", eb + "/orchestrator/runs", "start orchestrator", {
        "sources": [{"id": "s-export", "origin": "lab_fixture",
                     "source_label": "demo_export", "format": "records_json",
                     "content": json.dumps(PAGES)}],
        "budget": {"max_follow_ups": 3}})
    rid = run["run_id"]
    pending = run["awaiting_approval"]
    for i, req in enumerate(pending):
        if i < len(pending) - 1:
            api.call("aaron", "POST", f"{pb}/orchestrator/runs/{rid}/approve",
                     "approve follow-up", {"request_id": req})
        else:
            api.call("aaron", "POST", f"{pb}/orchestrator/runs/{rid}/reject",
                     "reject follow-up", {"request_id": req, "reason": "Not needed today"})
    run = api.call("ana", "POST", f"{pb}/orchestrator/runs/{rid}/resume", "resume run")
    out["orchestrator"] = {
        "status": run["status"], "iterations": run["iteration"],
        "adaptations": [a["kind"] for a in run["adaptations"]],
        "grounded_recommendations": sum(bool(r["references"]) for r in run["recommendations"])}

    # 8) Specialist review wave → independent audit → human review -----------------------
    wave = api.call("ana", "POST", eb + "/reviews/waves", "review wave", {"max_parallel": 4})
    out["wave"] = {"candidates": wave["candidates_total"],
                   "tasks": {t["domain"]: t["status"] for t in wave["tasks"]}}
    cands = {f["candidate"]["title"]: f for f in api.call("ana", "GET", eb + "/findings",
                                                         "list candidates")}

    def pick(prefix: str) -> dict[str, Any] | None:
        return next((v for k, v in sorted(cands.items()) if k.startswith(prefix)), None)

    decisions: dict[str, str] = {}
    plan = [("Login form submits credentials", "confirm", "low",
             "Password form posts over HTTP; isolated loopback lab limits exposure."),
            ("content-security-policy missing on User profile", "confirm", "low",
             "Header absent on an authenticated page; defence-in-depth control only."),
            ("In-scope script references third-party", "dismiss", "info",
             "Static reference only; no request or personal data was observed.")]
    for prefix, action, sev, just in plan:
        c = pick(prefix)
        if c is None or c["state"] != "verified":
            continue
        cid = c["candidate"]["id"]
        api.call("admin", "POST", f"{pb}/findings/{cid}/audit", "independent audit",
                 {"verdict": "accept_for_review", "rationale": "Provenance, scope and "
                                                               "assertions verified."})
        api.call("rita", "POST", f"{pb}/findings/{cid}/review", f"review ({action})", {
            "accept": action == "confirm", "severity": sev, "severity_justification": just,
            "rationale": "Independently reviewed against cited evidence."})
        decisions[c["candidate"]["title"]] = action
    xfo = pick("x-frame-options missing on Dashboard")
    if xfo is not None and xfo["state"] == "verified":
        api.call("admin", "POST", f"{pb}/findings/{xfo['candidate']['id']}/audit",
                 "audit (needs evidence)", {"verdict": "needs_more_evidence",
                                            "rationale": "Need frame-ancestors from CSP too."})
        decisions[xfo["candidate"]["title"]] = "needs_more_evidence"
    out["review_decisions"] = decisions

    # 9) Coverage for confirmed results (human-recorded, evidence-backed) ----------------
    feats = {f["label"]: f["id"] for c in api.call("ana", "GET", eb + "/mapping/features",
                                                   "features")["categories"]
             for f in c["features"]}
    cov_updates = []
    for title, action in decisions.items():
        if action != "confirm":
            continue
        cand = cands[title]["candidate"]
        fid, tc = cand["feature_ids"][0], cand["test_case_ids"][0]
        path = f"{eb}/coverage/{fid}/{tc}"
        api.call("ana", "POST", path, "coverage planned", {"state": "planned"})
        api.call("ana", "POST", path, "coverage in progress", {"state": "in_progress"})
        api.call("ana", "POST", path, "coverage failed", {
            "state": "failed", "reason": f"Confirmed finding: {title}",
            "evidence_ids": cand["evidence_ids"]})
        cov_updates.append(f"{tc}: failed")
    if "Login" in feats:
        lp = f"{eb}/coverage/{feats['Login']}/TC-AUTH-002"
        api.call("ana", "POST", lp, "coverage n/a", {
            "state": "not_applicable",
            "reason": "Brute-force testing was not approved for this demo."})
        cov_updates.append("TC-AUTH-002: not_applicable")
    out["coverage_updates"] = cov_updates

    # 10) Report: approved report.docx action → validation → download ------------------
    rep = api.call("ana", "POST", eb + "/reports", "generate report")
    val = api.call("ana", "GET", f"{pb}/reports/{rep['id']}/validate", "validate report")
    data = api.call("ana", "GET", f"{pb}/reports/{rep['id']}/download", "download report")
    report_path = workdir / "nethric-demo-report.docx"
    report_path.write_bytes(data)
    overview = api.call("ana", "GET", eb + "/overview", "overview")
    out.update(report={"id": rep["id"], "sha256": rep["sha256"], "path": str(report_path),
                       "findings": rep["findings"], "unconfirmed": rep["unconfirmed"],
                       "validation": val}, overview=overview,
               people={"analyst": "ana", "approver": "aaron", "auditor": "admin",
                       "reviewer": "rita"})
    (workdir / "demo_summary.json").write_text(json.dumps(out, indent=2, default=str))
    out["timings"] = api.timings
    return out
