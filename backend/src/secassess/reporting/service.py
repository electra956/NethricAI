"""Report service: an approved ``report.docx`` action that builds, renders, validates and
stores a DOCX report from stored records only.

Generation runs through the policy service and ExecutionGate (capability enabled by an
admin). A report that fails validation is not stored. ``validate`` later re-checks a
stored report against *current* records, so drift (e.g. a finding dismissed afterwards)
is visible. Report bytes are hashed and the hash anchored in the audit chain.
"""

from __future__ import annotations

import builtins
import threading
from typing import Any

from sqlalchemy import select

from secassess import __version__
from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import ActionRequest, RequestOrigin, ResourceEstimate
from secassess.contracts.common import Principal, PrincipalKind, Role, new_id, sha256_hex, utcnow
from secassess.contracts.evidence import INTEGRITY_SCOPE_NOTE
from secassess.contracts.mapping import CoverageState
from secassess.contracts.observation import UntrustedContent
from secassess.coverage.catalog_loader import baseline_catalog
from secassess.coverage.service import CoverageService
from secassess.evidence.integrity import EvidenceRecorder
from secassess.execution.gate import ExecutionContext
from secassess.mapping.service import MappingService
from secassess.recon.store import ObservationStore
from secassess.registries.service import RegistryService
from secassess.review.findings import FindingService
from secassess.storage.db import Database
from secassess.storage.orm import ReportRow
from secassess.storage.repositories import EngagementRepository, ProjectRepository
from secassess.wiring import Core

from .docx_report import (
    EvidenceRef,
    ReportFinding,
    ReportModel,
    UnconfirmedItem,
    render_docx,
    validate_docx,
)

CAPABILITY = "report.docx"
SERVICE = Principal(id="svc.reporting", kind=PrincipalKind.SYSTEM)


class ReportError(RuntimeError):
    pass


class ReportService:
    def __init__(self, *, db: Database, core: Core, audit: AuditSink, findings: FindingService,
                 coverage: CoverageService, mapping: MappingService,
                 observations: ObservationStore, evidence: EvidenceRecorder,
                 registries: RegistryService, engagements: EngagementRepository,
                 projects: ProjectRepository) -> None:
        self._db, self._core, self._audit = db, core, audit
        self._findings, self._coverage, self._mapping = findings, coverage, mapping
        self._obs, self._evidence, self._registries = observations, evidence, registries
        self._engagements, self._projects = engagements, projects
        self._staged: dict[str, dict[str, Any]] = {}
        self._out: dict[str, str] = {}
        self._errors: dict[str, list[str]] = {}
        self._lock = threading.Lock()

    def install(self, admin: Principal) -> None:
        self._core.gate.register_handler(CAPABILITY, self._handle, admin)

    # ------------------------------------------------------------------ model
    def build_model(self, project_id: str, engagement_id: str, report_id: str) -> ReportModel:
        row = self._engagements.get_for_project(project_id, engagement_id)
        proj = self._projects.get_by_id(project_id)
        if row is None or proj is None:
            raise ReportError("engagement not found")
        eng = self._engagements.to_contract(row)
        g = self._mapping.graph(project_id, engagement_id)
        views = self._mapping.features(g)
        labels = {v.node.id: v.node.label for v in views}
        matrix = self._coverage.matrix(project_id, engagement_id)
        states = {(f.view.node.id, i.pair.test_case.id): i.effective_state
                  for f in matrix.features for i in f.items}
        catalog = {t.id: t for t in baseline_catalog().test_cases}
        cands = self._findings.list_candidates(project_id, engagement_id)
        findings: list[ReportFinding] = []
        unconfirmed: list[UnconfirmedItem] = []
        caps: set[str] = set()
        for v in cands:
            c = v.candidate
            if v.state.value != "confirmed" or not v.finding:
                note = (v.verification and "; ".join(ch.detail for ch in v.verification.checks
                                                     if not ch.ok)) or c.uncertainty
                unconfirmed.append(UnconfirmedItem(title=c.title, domain=c.domain.value,
                                                   state=v.state.value, note=note[:300]))
                continue
            body, review = v.finding["body"], v.finding["reviews"][0]
            evs = []
            for eid in c.evidence_ids:
                ev = self._evidence.get(project_id, eid)
                if ev is None:
                    raise ReportError(f"evidence {eid} of a confirmed finding is missing")
                caps.add(ev.provenance.capability_id)
                evs.append(EvidenceRef(id=eid, sha256=ev.artifact.sha256,
                                       capability=ev.provenance.capability_id,
                                       summary=ev.summary[:160]))
            retest = []
            for fid in c.feature_ids:
                for tc in c.test_case_ids:
                    st = states.get((fid, tc))
                    retest.append(f"{tc}: " + (
                        "retest passed" if st is CoverageState.PASSED else
                        "open (latest review failed)" if st is CoverageState.FAILED else
                        "not retested" if st is None else f"not retested ({st.value})"))
            imp = c.impact
            risk = (f"Observed roles: {', '.join(imp.roles) or 'none observed'}; data: "
                    f"{', '.join(imp.data_categories) or 'none observed'}; workflows: "
                    f"{', '.join(imp.workflows) or 'none observed'}; reachability: "
                    f"{imp.reachability}. Assumptions: {'; '.join(imp.assumptions) or 'none'}.")
            justification = body["description"].split("Severity justification: ", 1)[-1]
            findings.append(ReportFinding(
                id=c.id, title=c.title, severity=body["severity"],
                severity_justification=justification, description=c.claim,
                domain=c.domain.value,
                feature_labels=tuple(labels.get(f, f) for f in c.feature_ids),
                test_case_ids=c.test_case_ids, evidence=tuple(evs), risk_rationale=risk,
                remediation=tuple(s for tc in c.test_case_ids if tc in catalog
                                  for s in catalog[tc].expected_secure_behavior),
                retest_status="; ".join(retest),
                auditor=(v.audit.auditor if v.audit else "unknown"),
                reviewer=review["reviewer"]["id"], limitations=tuple(body["limitations"])))
        obs = self._obs.list(project_id, engagement_id=engagement_id)
        evidence_rows = self._evidence_count(project_id, engagement_id)
        caps.update(str(e["provenance"]["capability_id"]) for e in evidence_rows)
        # Plus every capability the ExecutionGate actually started for this engagement
        # (e.g. evidence.review waves, earlier report.docx runs), from the signed audit log.
        caps.update(str(e.details["capability"]) for e in self._audit.events()
                    if e.action is AuditAction.EXECUTION_STARTED
                    and e.engagement_id == engagement_id and e.details.get("capability"))
        caps.add(CAPABILITY)  # this report is itself produced by an approved action
        prompts = [f"{e['entry_id']}@{e['version']}" for e in self._registries.list_entries(
            "prompt") if e["status"] in {"reviewed", "active"}]
        skills = [f"{e['entry_id']}@{e['version']}" for e in self._registries.list_entries(
            "skill") if e["status"] in {"reviewed", "active"}]
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        simulated = eng.environment.value == "isolated_lab"
        limitations = [
            INTEGRITY_SCOPE_NOTE,
            "Coverage reflects mapped review objectives only; unmapped functionality and "
            "objectives without evidence remain unknown, never 'passed'.",
            "Findings are limited to what approved, passive evidence supports; no automated "
            "exploitation or active validation was performed.",
            "Unconfirmed candidates are listed separately and are not findings.",
        ]
        if simulated:
            limitations.append("Simulated target: an isolated lab fixture on loopback, not a "
                               "production system.")
        return ReportModel(
            report_id=report_id, generated_at=utcnow(),
            project={"id": proj.id, "name": proj.name},
            engagement={"id": eng.id, "name": eng.name, "version": eng.version,
                        "environment": eng.environment.value,
                        "authorization_reference": eng.authorization_reference,
                        "window_start": eng.window_start.isoformat(),
                        "window_end": eng.window_end.isoformat(), "digest": row.pinned_digest},
            scope={"include": [f"{t.scheme}://{t.host}{':' + str(t.port) if t.port else ''}"
                               f"{t.path_prefix}" for t in eng.scope.include],
                   "exclude": [f"{t.scheme}://{t.host}{':' + str(t.port) if t.port else ''}"
                               f"{t.path_prefix}" for t in eng.scope.exclude],
                   "lab_hosts": sorted(eng.scope.lab_hosts)},
            methodology={"capabilities": sorted(caps), "prompts": prompts, "skills": skills,
                         "controls": ["default-deny policy service", "execution gate",
                                      "independent audit", "human review",
                                      f"catalog {baseline_catalog().version}",
                                      f"secassess {__version__}"]},
            executive={"confirmed": len(findings), "by_severity": by_sev,
                       "unconfirmed": len(unconfirmed), "observations": len(obs),
                       "evidence": len(evidence_rows)},
            features=[{"label": v.node.label, "type": v.feature_type.value,
                       "endpoints": [e.label for e in v.endpoints],
                       "auth": sorted({str(a["requirement"]) for a in v.auth}),
                       "basis": v.node.basis.value} for v in views],
            coverage=matrix.summary.as_dict(),
            coverage_rows=[{"feature": f.view.node.label, "total": f.summary.total,
                            "rollup": f.rollup.value, "coverage": f.summary.coverage.as_dict()}
                           for f in matrix.features],
            findings=tuple(findings), unconfirmed=tuple(unconfirmed),
            limitations=tuple(limitations), simulated=simulated,
        )

    def _evidence_count(self, project_id: str, engagement_id: str) -> builtins.list[Any]:
        from secassess.storage.recon_repositories import DatabaseEvidenceIndex

        return DatabaseEvidenceIndex(self._db).list(project_id, engagement_id)

    # --------------------------------------------------------------- generate
    def generate(self, *, engagement_id: str, analyst: Principal,
                 forbidden: tuple[str, ...] = ()) -> dict[str, Any]:
        if analyst.kind is not PrincipalKind.HUMAN or not analyst.has_role(Role.ANALYST):
            raise PermissionError("reports are generated by human analysts")
        rec = self._core.engagements.get(engagement_id)
        if rec is None:
            raise ReportError("engagement not found")
        eng = rec.engagement
        task_id = new_id("task")
        req = ActionRequest(
            request_id=new_id("req"), engagement_id=eng.id, engagement_version=eng.version,
            engagement_digest=rec.pinned_digest, task_id=task_id, capability_id=CAPABILITY,
            target=None, environment=eng.environment, requested_by=analyst,
            origin=RequestOrigin.ANALYST, derived_from_untrusted=False,
            estimate=ResourceEstimate(requests=0, tokens=0, wall_seconds=0, tasks=1))
        decision = self._core.policy.decide(req)
        if not decision.allowed:
            raise ReportError("report generation denied: "
                              + ", ".join(r.value for r in decision.reasons))
        with self._lock:
            self._staged[task_id] = {"project_id": eng.project_id, "analyst": analyst,
                                     "forbidden": forbidden}
        try:
            result = self._core.gate.execute(req, decision)
        finally:
            with self._lock:
                self._staged.pop(task_id, None)
                rid = self._out.pop(task_id, None)
                errors = self._errors.pop(task_id, [])
        if rid is None:
            raise ReportError(f"report not generated ({result.reason}): {'; '.join(errors)}")
        return self.get(eng.project_id, rid)

    def _handle(self, ctx: ExecutionContext) -> UntrustedContent:
        req = ctx.request
        with self._lock:
            staged = self._staged[req.task_id]
        pid = staged["project_id"]
        rid = new_id("rpt")
        model = self.build_model(pid, req.engagement_id, rid)
        data = render_docx(model)
        problems = validate_docx(data, model, staged["forbidden"])
        if problems:
            with self._lock:
                self._errors[req.task_id] = problems
            raise ReportError("validation failed")
        digest = sha256_hex(data)
        self._audit.append(actor=staged["analyst"], action=AuditAction.REPORT_GENERATED,
                           outcome="generated", project_id=pid,
                           engagement_id=req.engagement_id, subject_id=rid,
                           details={"sha256": digest, "model_digest": model.digest(),
                                    "findings": len(model.findings),
                                    "unconfirmed": len(model.unconfirmed)})
        with self._db.session() as s:
            s.add(ReportRow(id=rid, project_id=pid, engagement_id=req.engagement_id,
                            sha256=digest, size_bytes=len(data), data=data,
                            model_json=model.model_dump(mode="json"),
                            created_by=staged["analyst"].id, created_at=utcnow()))
        with self._lock:
            self._out[req.task_id] = rid
        return UntrustedContent.of(rid)

    # --------------------------------------------------------------- read
    def list(self, project_id: str, engagement_id: str) -> builtins.list[dict[str, Any]]:
        with self._db.session() as s:
            rows = s.execute(select(ReportRow).where(
                ReportRow.project_id == project_id, ReportRow.engagement_id == engagement_id,
            ).order_by(ReportRow.created_at)).scalars().all()
        return [self._meta(r) for r in rows]

    @staticmethod
    def _meta(r: ReportRow) -> dict[str, Any]:
        m = r.model_json
        return {"id": r.id, "sha256": r.sha256, "size_bytes": r.size_bytes,
                "created_by": r.created_by, "created_at": r.created_at.isoformat(),
                "findings": len(m["findings"]), "unconfirmed": len(m["unconfirmed"]),
                "coverage": m["coverage"]["coverage"], "simulated": m["simulated"]}

    def _row(self, project_id: str, report_id: str) -> ReportRow:
        with self._db.session() as s:
            r = s.get(ReportRow, report_id)
        if r is None or r.project_id != project_id:
            raise ReportError("report not found")
        return r

    def get(self, project_id: str, report_id: str) -> dict[str, Any]:
        return self._meta(self._row(project_id, report_id))

    def model(self, project_id: str, report_id: str) -> ReportModel:
        """The stored model the report was rendered from (source of truth for validation)."""
        return ReportModel.model_validate(self._row(project_id, report_id).model_json)

    def download(self, project_id: str, report_id: str) -> bytes:
        r = self._row(project_id, report_id)
        if sha256_hex(r.data) != r.sha256:
            raise ReportError("stored report bytes do not match their SHA-256")
        return bytes(r.data)

    def validate(self, project_id: str, report_id: str) -> dict[str, Any]:
        """Re-check a stored report against its model, its anchor and *current* records."""
        r = self._row(project_id, report_id)
        problems: list[str] = []
        anchor = next((e.details.get("sha256") for e in reversed(self._audit.events())
                       if e.action is AuditAction.REPORT_GENERATED and e.subject_id == r.id),
                      None)
        if sha256_hex(r.data) != r.sha256 or anchor != r.sha256:
            problems.append("report bytes do not match the recorded SHA-256")
        stored = ReportModel.model_validate(r.model_json)
        problems += validate_docx(r.data, stored)
        current = self.build_model(project_id, r.engagement_id, r.id)
        now_ids = {f.id: f.severity for f in current.findings}
        then_ids = {f.id: f.severity for f in stored.findings}
        if now_ids != then_ids:
            problems.append("reviewed findings changed since the report was generated")
        if current.coverage["coverage"] != stored.coverage["coverage"]:
            problems.append("coverage changed since the report was generated")
        return {"report_id": r.id, "valid": not problems, "problems": problems,
                "integrity_note": INTEGRITY_SCOPE_NOTE}
