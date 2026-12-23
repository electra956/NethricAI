"""Phase 6 test support: lab engagement + platform + fixture inventory exports."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secassess.api.platform import Platform, build_platform
from secassess.contracts import (
    ApprovedEngagement,
    EngagementScope,
    Environment,
    ExecutionBudget,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.common import Principal, Role, utcnow
from secassess.contracts.engagement import DataHandling
from secassess.contracts.knowledge import DeclaredFormat, SourceType, Visibility
from secassess.contracts.orchestrator import InventorySource
from secassess.contracts.project import DataClassification
from secassess.knowledge.hub import Reader
from secassess.labs.demo_fixture_exports import API, BASE, PAGES
from secassess.policy.service import PolicyConfig

from .phase5_support import CHECKLIST_MD, human

__all__ = ["API", "BASE", "PAGES"]

E = "eng-orch"


def source(sid: str, records: dict[str, Any]) -> InventorySource:
    return InventorySource(id=sid, origin="lab_fixture", source_label="demo_fixture_export",
                           format="records_json", content=json.dumps(records))


@dataclass
class OrchRig:
    plat: Platform
    analyst: Principal
    approver: Principal
    admin: Principal
    pid: str

    @property
    def orch(self) -> Any:
        return self.plat.orchestrator


def lab_engagement(pid: str, approver: str, **kw: Any) -> ApprovedEngagement:
    now = utcnow()
    base: dict[str, Any] = dict(
        id=E, version=1, project_id=pid, name="Demo portal (lab)",
        authorization_reference="LAB-FIXTURE-001", environment=Environment.ISOLATED_LAB,
        scope=EngagementScope(
            include=(ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host="127.0.0.1",
                                 port=8765),),
            exclude=(ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host="127.0.0.1",
                                 port=8765, path_prefix="/admin"),),
            lab_hosts=frozenset({"127.0.0.1"})),
        allowed_capabilities=frozenset({"inventory.import", "mapping.browser_snapshot"}),
        budget=ExecutionBudget(max_requests=500, max_wall_seconds=36_000, max_tokens=10_000,
                               max_tasks=50),
        data_handling=DataHandling(),
        window_start=now.replace(year=now.year - 1), window_end=now.replace(year=now.year + 1),
        approved_by=approver,
    )
    base.update(kw)
    return ApprovedEngagement(**base)


def build(tmp_path: Path, *, knowledge: bool = True, model: Any = None,
          engagement_kw: dict[str, Any] | None = None, **plat_kw: Any) -> OrchRig:
    tmp_path.mkdir(parents=True, exist_ok=True)
    plat = build_platform(database_url=f"sqlite:///{(tmp_path / 'o.db').as_posix()}",
                          config=PolicyConfig(workers_enabled=True), **plat_kw)
    ids = {}
    for name, roles in (("admin", [Role.ADMIN, Role.REVIEWER, Role.ANALYST,
                                   Role.ENGAGEMENT_APPROVER, Role.ACTION_APPROVER]),
                        ("analyst", [Role.ANALYST]),
                        ("approver", [Role.ACTION_APPROVER, Role.REVIEWER])):
        ids[name] = (plat.users.create(email=f"{name}@t.test", display_name=name,
                                       password_hash="x", roles=roles).id, roles)
    pid = plat.projects.create(name="Lab", description="", owner_id=ids["admin"][0],
                               classification=DataClassification.INTERNAL,
                               external_processing_allowed=False).id
    for who in ("analyst", "approver"):
        plat.projects.add_member(project_id=pid, user_id=ids[who][0], roles=ids[who][1])
    mk = {k: human(v[0], *v[1]) for k, v in ids.items()}
    eng = lab_engagement(pid, mk["admin"].id, **(engagement_kw or {}))
    rec = plat.core.engagements.register(eng, mk["admin"])
    plat.engagements.save(engagement=eng, pinned_digest=rec.pinned_digest, status=rec.status,
                          target_url=BASE + "/", task_categories=["inventory", "analyst_mapping"])
    for cap in ("inventory.import", "mapping.browser_snapshot"):
        plat.core.capabilities.enable(cap, mk["admin"])
    plat.recon.install(mk["admin"])
    if model is not None:
        plat.orchestrator._model = model
    rig = OrchRig(plat, mk["analyst"], mk["approver"], mk["admin"], pid)
    if knowledge:
        hub = plat.knowledge
        ra = Reader.human(mk["admin"].id, [pid])
        col = hub.create_collection(actor=mk["admin"], reader=ra, name="Lab references",
                                    visibility=Visibility.PROJECT, project_id=pid)
        doc, _ = hub.add_document(actor=mk["admin"], reader=ra, collection_id=col.id,
                                  title="Authentication hardening checklist",
                                  source_type=SourceType.CHECKLIST,
                                  declared_format=DeclaredFormat.MARKDOWN,
                                  data=CHECKLIST_MD.encode())
        hub.approve_document(actor=mk["approver"], reader=Reader.human(mk["approver"].id, [pid]),
                             document_id=doc.id)
        hub.assign_agent(actor=mk["admin"], reader=ra, collection_id=col.id,
                         agent_id="agent.orchestrator", project_id=pid)
    return rig
