"""Phase 6 demo: the four agentic characteristics on the deterministic lab fixture.

    uv run python scripts/phase6_demo.py

Runs entirely in a temporary directory (SQLite + LangGraph checkpoints) against an
``isolated_lab`` engagement on 127.0.0.1:8765. No network traffic is generated: inventory
comes from the fixture's exports, and approved follow-ups are left for the analyst.

1. Autonomy      - the orchestrator selects and runs permitted tasks on its own.
2. Reasoning     - recommendations cite observed structure and approved sources.
3. Planning      - typed tasks with ids and dependencies, replanned per iteration.
4. Adaptability  - new evidence (rate limiting, auth surface) changes the plan.
Plus: a human-approval interrupt, a "process restart", resumption and policy-made ALLOWs.
"""

from __future__ import annotations

import json
import tempfile
from datetime import timedelta
from pathlib import Path

from secassess.api.platform import build_platform
from secassess.contracts import (
    ApprovedEngagement,
    EngagementScope,
    Environment,
    ExecutionBudget,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.common import Principal, PrincipalKind, Role, utcnow
from secassess.contracts.knowledge import DeclaredFormat, SourceType, Visibility
from secassess.contracts.orchestrator import InventorySource, RunBudget
from secassess.contracts.project import DataClassification
from secassess.contracts.recon import ObservationOrigin, ReconModule
from secassess.knowledge.hub import Reader
from secassess.labs.demo_fixture_exports import API, PAGES
from secassess.orchestrator.engine import Orchestrator
from secassess.policy.service import PolicyConfig
from secassess.recon.parsers import ImportFormat

CHECKLIST = """# Authentication hardening checklist

## Brute force protection
Limit repeated failed login attempts with throttling or a temporary account lockout
(CWE-307, A07:2021).

## Session cookies
Session cookies must set Secure, HttpOnly and SameSite (CWE-614, CWE-1004).
"""


def human(uid: str, *roles: Role) -> Principal:
    return Principal(id=uid, kind=PrincipalKind.HUMAN, roles=frozenset(roles))


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="secassess-phase6-"))
    plat = build_platform(database_url=f"sqlite:///{(tmp / 'demo.db').as_posix()}",
                          config=PolicyConfig(workers_enabled=True))  # lab-only opt-in
    uid = {n: plat.users.create(email=f"{n}@lab.test", display_name=n,
                                password_hash="!login-disabled",  # noqa: S106 - no login
                                roles=list(r)).id
           for n, r in (("admin", (Role.ADMIN, Role.ENGAGEMENT_APPROVER, Role.ANALYST)),
                        ("analyst", (Role.ANALYST,)),
                        ("approver", (Role.ACTION_APPROVER, Role.REVIEWER)))}
    admin = human(uid["admin"], Role.ADMIN, Role.ENGAGEMENT_APPROVER, Role.ANALYST)
    analyst = human(uid["analyst"], Role.ANALYST)
    approver = human(uid["approver"], Role.ACTION_APPROVER, Role.REVIEWER)
    pid = plat.projects.create(name="Lab", description="", owner_id=admin.id,
                               classification=DataClassification.INTERNAL,
                               external_processing_allowed=False).id
    for u in (analyst, approver):
        plat.projects.add_member(project_id=pid, user_id=u.id, roles=list(u.roles))
    now = utcnow()
    eng = ApprovedEngagement(
        id="eng-demo", version=1, project_id=pid, name="Acme Demo Portal (lab)",
        authorization_reference="LAB-FIXTURE-001", environment=Environment.ISOLATED_LAB,
        scope=EngagementScope(
            include=(ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host="127.0.0.1",
                                 port=8765),),
            exclude=(ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host="127.0.0.1",
                                 port=8765, path_prefix="/admin"),),
            lab_hosts=frozenset({"127.0.0.1"})),
        allowed_capabilities=frozenset({"inventory.import", "mapping.browser_snapshot"}),
        budget=ExecutionBudget(max_requests=500, max_wall_seconds=36_000, max_tokens=1,
                               max_tasks=50),
        window_start=now - timedelta(hours=1), window_end=now + timedelta(days=7),
        approved_by=admin.id)
    rec = plat.core.engagements.register(eng, admin)
    plat.engagements.save(engagement=eng, pinned_digest=rec.pinned_digest, status=rec.status,
                          target_url="http://127.0.0.1:8765/", task_categories=["inventory"])
    for cap in ("inventory.import", "mapping.browser_snapshot"):
        plat.core.capabilities.enable(cap, admin)  # explicit admin step
    plat.recon.install(admin)
    hub, ra = plat.knowledge, Reader.human(admin.id, [pid])
    col = hub.create_collection(actor=admin, reader=ra, name="Lab references",
                                visibility=Visibility.PROJECT, project_id=pid)
    doc, _ = hub.add_document(actor=admin, reader=ra, collection_id=col.id,
                              title="Authentication hardening checklist",
                              source_type=SourceType.CHECKLIST,
                              declared_format=DeclaredFormat.MARKDOWN, data=CHECKLIST.encode())
    hub.approve_document(actor=approver, reader=Reader.human(approver.id, [pid]),
                         document_id=doc.id)
    hub.assign_agent(actor=admin, reader=ra, collection_id=col.id,
                     agent_id="agent.orchestrator", project_id=pid)

    src = InventorySource(id="s-pages", origin="lab_fixture", source_label="demo_export",
                          format="records_json", content=json.dumps(PAGES))
    v = plat.orchestrator.start(engagement_id="eng-demo", analyst=analyst, sources=[src],
                                budget=RunBudget(max_follow_ups=3))
    run = v["run_id"]
    print(f"run {run}: {v['status']} after {v['steps']} steps, iteration {v['iteration']}")
    print("PLANNING     tasks:", [f"{t['id']}:{t['kind']}<-{t['depends_on']}" for t in v["tasks"]])
    print("             awaiting human approval for:", [f["target"] for f in v["follow_ups"]])

    plat.orchestrator.close()  # simulate a process restart while paused
    o2 = Orchestrator(
        db=plat.db, core=plat.core, recon=plat.recon, mapping=plat.mapping,
        coverage=plat.coverage, hub=plat.knowledge, grounding=plat.grounding,
        prompts=plat.orchestrator._prompts, audit=plat.audit_log,
        checkpoint_path=str(tmp / "demo.db") + ".checkpoints")
    fu = o2.view(run)["follow_ups"]
    o2.approve(run, fu[0]["request_id"], approver)
    o2.approve(run, fu[1]["request_id"], approver)
    o2.reject(run, fu[2]["request_id"], approver, "not in today's window")
    # The analyst executes an approved follow-up; the capture becomes new evidence.
    plat.recon.run_import(engagement_id="eng-demo", requested_by=analyst,
                          origin=ObservationOrigin.LAB_FIXTURE, source_label="analyst_capture",
                          fmt=ImportFormat.RECORDS_JSON, modules=list(ReconModule),
                          content=json.dumps(API).encode())
    v = o2.resume(run, analyst)
    print(f"resumed after restart -> {v['status']} ({v['status_reason']}), "
          f"{v['iteration']} iterations, {v['steps']} steps")
    print("AUTONOMY     tasks done without step-by-step input:",
          sum(t["state"] == "done" for t in v["tasks"]))
    grounded = next(r for r in v["recommendations"] if r["references"])
    print("REASONING    ", grounded["test_case_id"], "-", grounded["rationale"])
    print("ADAPTABILITY", *[f"\n  - [{a['kind']}] {a['change']} (evidence: "
                            f"{len(a['evidence'])} item(s))" for a in v["adaptations"]])
    print("PLANNING     plan history:",
          [(p["iteration"], p["why"][:50], len(p["added"])) for p in v["plan_history"]])
    print("POLICY       follow-ups:", [(f["target"].rsplit(":", 1)[-1], f["status"])
                                       for f in v["follow_ups"]])
    print("PROMPTS      ", v["prompt_manifests"][0]["prompts"], v["prompt_manifests"][0]["skills"])
    o2.close()


if __name__ == "__main__":
    main()
