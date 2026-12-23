"""Candidate findings: duplicate merging, verification, independent audit, human review.

Fail-safe rules:
* Every state change is written to the audit log *before* the database; if the audit log
  is unavailable the change is refused (``AuditUnavailableError``) — no silent
  confirmations during an audit outage.
* Stored candidates, verification reports and audit decisions are anchored in the signed
  audit chain by digest; a row edited outside the service no longer matches its anchor and
  is treated as untrustworthy (record-integrity failure / ignored decision).
* The originating agent can neither audit nor review its own candidate; the auditor cannot
  be the reviewer; only a human reviewer with severity justification confirms, and
  confirmation re-verifies evidence at that moment.
* Confirmation produces a Phase 1 ``Finding`` whose contract itself refuses CONFIRMED
  without an independent accepted review of the current content digest.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from secassess.audit.log import AuditSink
from secassess.contracts.assessment import (
    AuditDecision,
    AuditVerdict,
    CandidateFinding,
    CandidateState,
    Check,
    SpecialistDomain,
    VerificationReport,
)
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import (
    Principal,
    PrincipalKind,
    Role,
    canonical_json,
    new_id,
    sha256_hex,
    utcnow,
)
from secassess.contracts.finding import Finding, FindingBody, FindingStatus, Severity
from secassess.contracts.recon import ReconObservation, ScopeStatus
from secassess.contracts.review import Review, ReviewSubject, ReviewVerdict
from secassess.coverage.catalog_loader import baseline_catalog
from secassess.coverage.mapping import facts_for, map_feature
from secassess.evidence.integrity import EvidenceRecorder
from secassess.mapping.service import MappingService
from secassess.policy.registries import EngagementRegistry
from secassess.recon.scope_status import classify_url
from secassess.recon.store import ObservationStore
from secassess.storage.db import Database
from secassess.storage.orm import (
    AuditDecisionRow,
    CandidateFindingRow,
    ConfirmedFindingRow,
    VerificationReportRow,
)

from .impact import analyze, max_supported_severity
from .specialists import RawCandidate

VERIFIER = Principal(id="svc.verifier", kind=PrincipalKind.SYSTEM)
_SEV_ORDER = ["info", "low", "medium", "high", "critical"]
DOMAIN_AREAS: dict[SpecialistDomain, frozenset[str]] = {
    SpecialistDomain.AUTHENTICATION: frozenset({"authentication", "session"}),
    SpecialistDomain.SESSION: frozenset({"session", "authentication"}),
    SpecialistDomain.AUTHORIZATION: frozenset({"api_authorization", "user_profile"}),
    SpecialistDomain.API: frozenset({"api_authorization"}),
    SpecialistDomain.CLIENT_INPUT: frozenset({"session"}),
    SpecialistDomain.CONFIGURATION: frozenset({"configuration"}),
    SpecialistDomain.PRIVACY: frozenset({"privacy"}),
    SpecialistDomain.BUSINESS_LOGIC: frozenset({"business_workflow"}),
    SpecialistDomain.SERVER_INPUT: frozenset(),
    SpecialistDomain.FILE_HANDLING: frozenset(),
    SpecialistDomain.AI_APPLICATION: frozenset(),
}
# Minimal observation kinds that can support each objective (evidence sufficiency).
SUFFICIENT_KINDS: dict[str, frozenset[str]] = {
    "TC-AUTH-001": frozenset({"form", "http_response"}),
    "TC-AUTH-004": frozenset({"cookie_attributes"}),
    "TC-AUTH-009": frozenset({"form"}),
    "TC-CFG-001": frozenset({"security_header"}),
    "TC-API-006": frozenset({"cors_header"}),
    "TC-API-001": frozenset({"http_response"}),
    "TC-PRV-003": frozenset({"js_reference"}),
}
_ESCALATION = re.compile(
    r"account takeover|remote code execution|\brce\b|full compromise|complete compromise|"
    r"data breach|exfiltrat|exploit chain|chained|pivot|lateral movement|"
    r"privilege escalation|take over|compromise[sd]? the", re.I)


class FindingError(ValueError):
    pass


class FindingPermissionError(PermissionError):
    pass


class AuditUnavailableError(RuntimeError):
    pass


def fingerprint(project_id: str, engagement_id: str, domain: SpecialistDomain, claim_key: str,
                feature_ids: Sequence[str], test_case_ids: Sequence[str]) -> str:
    return sha256_hex(canonical_json([project_id, engagement_id, domain.value, claim_key,
                                      sorted(feature_ids), sorted(test_case_ids)]))


def _attr(o: ReconObservation, name: str) -> Any:
    if name in {"kind", "subject", "scope_status"}:
        v = getattr(o, name)
        return v.value if hasattr(v, "value") else v
    v = o.attributes.get(name)
    return list(v) if isinstance(v, tuple) else v


def _conflicts(o: ReconObservation) -> tuple[str, ...]:
    v = o.attributes.get("conflicting_attributes")
    return v if isinstance(v, tuple) else ()


@dataclass(frozen=True)
class CandidateView:
    candidate: CandidateFinding
    state: CandidateState
    digest: str
    verification: VerificationReport | None
    audit: AuditDecision | None
    finding: dict[str, Any] | None


class FindingService:
    def __init__(self, *, db: Database, audit: AuditSink, evidence: EvidenceRecorder,
                 observations: ObservationStore, mapping: MappingService,
                 engagements: EngagementRegistry) -> None:
        self._db = db
        self._audit = audit
        self._evidence = evidence
        self._obs = observations
        self._mapping = mapping
        self._engagements = engagements

    # ----------------------------------------------------------------- audit gate
    def _record(self, actor: Principal, action: AuditAction, outcome: str, project_id: str,
                engagement_id: str, subject: str, **details: Any) -> None:
        try:
            self._audit.append(actor=actor, action=action, outcome=outcome,
                               project_id=project_id, engagement_id=engagement_id,
                               subject_id=subject, details=details)
        except Exception:
            raise AuditUnavailableError(
                "audit log unavailable: refusing to change finding state") from None

    def _anchor(self, action: AuditAction, subject: str, key: str = "digest") -> str | None:
        for e in reversed(self._audit.events()):
            if e.action is action and e.subject_id == subject:
                v = e.details.get(key)
                return v if isinstance(v, str) else None
        return None

    # ------------------------------------------------------------------- storage
    def _row(self, candidate_id: str) -> CandidateFindingRow:
        with self._db.session() as s:
            row = s.get(CandidateFindingRow, candidate_id)
        if row is None:
            raise FindingError("candidate not found")
        return row

    def get(self, project_id: str, candidate_id: str) -> CandidateView:
        row = self._row(candidate_id)
        if row.project_id != project_id:
            raise FindingError("candidate not found")
        cand = CandidateFinding.model_validate(row.record_json)
        with self._db.session() as s:
            vrow = s.execute(select(VerificationReportRow).where(
                VerificationReportRow.candidate_id == candidate_id
            ).order_by(VerificationReportRow.created_at.desc())).scalars().first()
            frow = s.execute(select(ConfirmedFindingRow).where(
                ConfirmedFindingRow.candidate_id == candidate_id)).scalars().first()
        return CandidateView(
            candidate=cand, state=CandidateState(row.state), digest=row.digest,
            verification=VerificationReport.model_validate(vrow.record_json) if vrow else None,
            audit=self.effective_audit(candidate_id),
            finding=dict(frow.record_json) if frow else None)

    def list_candidates(self, project_id: str, engagement_id: str) -> list[CandidateView]:
        with self._db.session() as s:
            ids = s.execute(select(CandidateFindingRow.id).where(
                CandidateFindingRow.project_id == project_id,
                CandidateFindingRow.engagement_id == engagement_id,
            ).order_by(CandidateFindingRow.created_at)).scalars().all()
        return [self.get(project_id, i) for i in ids]

    def _save(self, c: CandidateFinding, state: CandidateState, *, new: bool) -> str:
        digest = c.digest()
        now = utcnow()
        with self._db.session() as s:
            if new:
                s.add(CandidateFindingRow(id=c.id, project_id=c.project_id,
                                          engagement_id=c.engagement_id,
                                          fingerprint=c.fingerprint, state=state.value,
                                          record_json=c.model_dump(mode="json"),
                                          digest=digest, created_at=now, updated_at=now))
            else:
                row = s.get(CandidateFindingRow, c.id)
                assert row is not None
                row.state, row.record_json, row.digest, row.updated_at = (
                    state.value, c.model_dump(mode="json"), digest, now)
        return digest

    def _set_state(self, candidate_id: str, state: CandidateState) -> None:
        with self._db.session() as s:
            row = s.get(CandidateFindingRow, candidate_id)
            assert row is not None
            row.state, row.updated_at = state.value, utcnow()

    # -------------------------------------------------------------------- submit
    def submit(self, raw: RawCandidate, *, project_id: str, engagement_id: str,
               domain: SpecialistDomain, produced_by: Principal, task_id: str,
               wave_id: str) -> tuple[CandidateFinding, bool]:
        """Store a candidate; an existing candidate with the same fingerprint is merged
        (evidence union, sightings + 1) instead of duplicated. Returns (candidate, merged)."""
        fp = fingerprint(project_id, engagement_id, domain, raw.claim_key, raw.feature_ids,
                         raw.test_case_ids)
        with self._db.session() as s:
            existing = s.execute(select(CandidateFindingRow).where(
                CandidateFindingRow.fingerprint == fp)).scalars().first()
        if existing is not None and existing.state in {CandidateState.CONFIRMED.value,
                                                       CandidateState.DISMISSED.value}:
            # A closed finding is never silently reopened or altered by a later sighting.
            self._record(produced_by, AuditAction.FINDING_CANDIDATE, "duplicate_of_closed",
                         project_id, engagement_id, existing.id, digest=existing.digest)
            return CandidateFinding.model_validate(existing.record_json), True
        if existing is not None:
            old = CandidateFinding.model_validate(existing.record_json)
            merged = old.model_copy(update={
                "evidence_ids": tuple(sorted({*old.evidence_ids, *raw.evidence_ids})),
                "assertions": tuple({a.digest(): a for a in (*old.assertions,
                                                             *raw.assertions)}.values()),
                "sightings": old.sightings + 1})
            merged = CandidateFinding.model_validate(merged.model_dump())
            digest = merged.digest()
            self._record(produced_by, AuditAction.FINDING_CANDIDATE, "duplicate_merged",
                         project_id, engagement_id, merged.id, digest=digest,
                         sightings=merged.sightings)
            # Merged evidence must be re-verified; earlier audit decisions no longer apply.
            self._save(merged, CandidateState.SUBMITTED, new=False)
            return merged, True
        c = CandidateFinding(
            id=new_id("cand"), fingerprint=fp, project_id=project_id,
            engagement_id=engagement_id, domain=domain, produced_by=produced_by.id,
            task_id=task_id, wave_id=wave_id, **raw.model_dump())
        self._record(produced_by, AuditAction.FINDING_CANDIDATE, "submitted", project_id,
                     engagement_id, c.id, digest=c.digest(), domain=domain.value,
                     test_cases=list(c.test_case_ids))
        self._save(c, CandidateState.SUBMITTED, new=True)
        return c, False

    # -------------------------------------------------------------------- verify
    def verify(self, project_id: str, candidate_id: str) -> VerificationReport:
        row = self._row(candidate_id)
        if row.project_id != project_id:
            raise FindingError("candidate not found")
        checks: list[Check] = []
        try:
            c = CandidateFinding.model_validate(row.record_json)
        except Exception:
            checks.append(Check(name="record_integrity", ok=False,
                                detail="stored candidate fails contract validation"))
            return self._store_report(project_id, row.engagement_id, candidate_id,
                                      row.digest, checks)
        anchor = self._anchor(AuditAction.FINDING_CANDIDATE, c.id)
        checks.append(Check(name="record_integrity",
                            ok=anchor == row.digest == c.digest(),
                            detail="candidate matches its audit anchor" if anchor == row.digest
                            == c.digest() else "candidate record differs from its audit anchor"))
        checks += self._verify_content(c)
        return self._store_report(project_id, c.engagement_id, c.id, row.digest, checks)

    def _verify_content(self, c: CandidateFinding) -> list[Check]:
        rec = self._engagements.get(c.engagement_id)
        if rec is None:
            return [Check(name="provenance", ok=False, detail="engagement not found")]
        eng = rec.engagement
        events = self._audit.events()
        ev_anchor = {e.subject_id: e.details.get("sha256") for e in events
                     if e.action is AuditAction.EVIDENCE_RECORDED}
        allows = {e.subject_id for e in events
                  if e.action is AuditAction.POLICY_DECISION and e.outcome == "allow"}
        prov, integ = [], []
        for eid in c.evidence_ids:
            ev = self._evidence.get(c.project_id, eid)
            if ev is None or ev.engagement_id != c.engagement_id:
                prov.append(f"{eid}: not evidence of this engagement")
                integ.append(f"{eid}: no verifiable bytes for this engagement")
                continue
            if ev.provenance.capability_id not in eng.allowed_capabilities:
                prov.append(f"{eid}: capability {ev.provenance.capability_id} not approved")
            if ev.provenance.decision_id not in allows:
                prov.append(f"{eid}: no recorded ALLOW decision")
            if ev_anchor.get(eid) != ev.artifact.sha256:
                integ.append(f"{eid}: metadata differs from audit anchor")
            if self._evidence.read_verified(c.project_id, eid) is None:
                integ.append(f"{eid}: bytes do not match SHA-256")
        checks = [
            Check(name="provenance", ok=not prov, detail="; ".join(prov)[:500] or
                  "approved capability, recorded ALLOW decision"),
            Check(name="byte_integrity", ok=not integ, detail="; ".join(integ)[:500] or
                  "evidence bytes and anchors verified (byte integrity only)"),
        ]
        scope, asserts, kinds = [], [], set()
        for a in c.assertions:
            o = self._obs.get(c.project_id, a.observation_id)
            if o is None or o.engagement_id != c.engagement_id:
                scope.append(f"{a.observation_id}: unknown observation")
                continue
            if not set(o.evidence_refs) & set(c.evidence_ids):
                scope.append(f"{o.id}: not contained in the cited evidence")
            in_scope = o.scope_status is ScopeStatus.IN_SCOPE or (
                o.kind == "js_reference" and isinstance(o.attributes.get("script_url"), str)
                and classify_url(str(o.attributes["script_url"]), eng)[0]
                is ScopeStatus.IN_SCOPE)
            if not in_scope:
                scope.append(f"{o.id}: observation outside approved scope")
            actual = _attr(o, a.attribute)
            if actual != a.equals:
                asserts.append(f"{o.id}.{a.attribute} is {actual!r}, not {a.equals!r}")
            elif a.attribute in _conflicts(o):
                asserts.append(f"{o.id}.{a.attribute} has conflicting sightings; reconcile "
                               "the evidence before relying on it")
            kinds.add(o.kind)
        checks.append(Check(name="scope_binding", ok=not scope, detail="; ".join(scope)[:500]
                            or "all cited observations are in scope and in the evidence"))
        checks.append(Check(name="assertions", ok=not asserts, detail="; ".join(asserts)[:500]
                            or "all assertions hold against stored observations"))
        need = set().union(*(SUFFICIENT_KINDS.get(tc, frozenset()) for tc in c.test_case_ids))
        suff_ok = bool(kinds) and (not need or bool(need & kinds))
        checks.append(Check(name="sufficiency", ok=suff_ok, detail=(
            f"supporting observation kinds {sorted(kinds)}" if suff_ok else
            f"objective needs one of {sorted(need)}; cited {sorted(kinds) or 'none'}")))
        g = self._mapping.graph(c.project_id, c.engagement_id)
        views = {v.node.id: v for v in self._mapping.features(g)}
        catalog = baseline_catalog()
        obj = []
        for fid in c.feature_ids:
            v = views.get(fid)
            if v is None:
                obj.append(f"{fid}: feature not in the current map")
                continue
            mapped = {p.test_case.id for p in map_feature(facts_for(v, g), catalog)}
            obj += [f"{tc} not mapped to {v.node.label}" for tc in c.test_case_ids
                    if tc not in mapped]
        areas = {t.objective_area for t in catalog.test_cases if t.id in c.test_case_ids}
        if not areas & DOMAIN_AREAS[c.domain]:
            obj.append(f"objective areas {sorted(areas)} outside {c.domain.value}")
        checks.append(Check(name="objective", ok=not obj, detail="; ".join(obj)[:500]
                            or "test objectives apply to the cited features"))
        observed = analyze(g, c.feature_ids)
        sup = []
        if not set(c.impact.roles) <= set(observed.roles):
            sup.append(f"roles {sorted(set(c.impact.roles) - set(observed.roles))} not observed")
        if not set(c.impact.data_categories) <= set(observed.data_categories):
            sup.append("data categories not present in observed schemas")
        if not set(c.impact.workflows) <= set(observed.workflows):
            sup.append("workflows not observed")
        if c.impact.reachability == "observed" and observed.reachability != "observed":
            sup.append("reachability claimed but not observed")
        if c.impact.unauthenticated_reachable and not observed.unauthenticated_reachable:
            sup.append("unauthenticated reachability claimed but not observed")
        if m := _ESCALATION.search(f"{c.title} {c.claim} {c.severity_justification}"):
            sup.append(f"unsupported conclusion: '{m.group(0)}'")
        ceiling = max_supported_severity(observed)
        if _SEV_ORDER.index(c.severity_proposed.value) > _SEV_ORDER.index(ceiling):
            sup.append(f"severity {c.severity_proposed.value} exceeds evidence-supported "
                       f"{ceiling}")
        checks.append(Check(name="support", ok=not sup, detail="; ".join(sup)[:500]
                            or "impact and severity within observed facts"))
        return checks

    def _store_report(self, project_id: str, engagement_id: str, candidate_id: str,
                      digest: str, checks: list[Check]) -> VerificationReport:
        report = VerificationReport(
            id=new_id("vrf"), candidate_id=candidate_id, candidate_digest=digest,
            passed=all(ch.ok for ch in checks), checks=tuple(checks), verifier=VERIFIER.id,
            verified_at=utcnow())
        current = CandidateState(self._row(candidate_id).state)
        closed = {CandidateState.CONFIRMED, CandidateState.DISMISSED}
        later = {CandidateState.AUDIT_ACCEPTED, CandidateState.AUDIT_REJECTED,
                 CandidateState.NEEDS_MORE_EVIDENCE}
        if current in closed:
            state = current  # a closed finding is never moved by re-verification
        elif not report.passed:
            state = CandidateState.REJECTED
        else:
            state = current if current in later else CandidateState.VERIFIED
        self._record(VERIFIER, AuditAction.FINDING_VERIFIED, state.value, project_id,
                     engagement_id, candidate_id, report_id=report.id,
                     digest=report.digest(),
                     failed=[ch.name for ch in checks if not ch.ok])
        with self._db.session() as s:
            s.add(VerificationReportRow(id=report.id, candidate_id=candidate_id,
                                        project_id=project_id,
                                        record_json=report.model_dump(mode="json"),
                                        created_at=report.verified_at))
        self._set_state(candidate_id, state)
        return report

    # --------------------------------------------------------------------- audit
    def effective_audit(self, candidate_id: str) -> AuditDecision | None:
        """Latest decision whose stored form still matches its audit-chain anchor."""
        with self._db.session() as s:
            rows = s.execute(select(AuditDecisionRow).where(
                AuditDecisionRow.candidate_id == candidate_id
            ).order_by(AuditDecisionRow.created_at.desc())).scalars().all()
        for r in rows:
            d = AuditDecision.model_validate(r.record_json)
            if self._anchor(AuditAction.FINDING_AUDIT, f"{candidate_id}:{d.id}") == d.digest():
                return d
        return None

    def audit_decision(self, project_id: str, candidate_id: str, auditor: Principal,
                       verdict: AuditVerdict, rationale: str) -> AuditDecision:
        view = self.get(project_id, candidate_id)
        c = view.candidate
        if auditor.id == c.produced_by:
            raise FindingPermissionError("the originating agent cannot audit its own finding")
        if auditor.kind is PrincipalKind.HUMAN:
            if not auditor.has_role(Role.REVIEWER):
                raise FindingPermissionError("human auditors need the reviewer role")
        elif not (auditor.kind is PrincipalKind.AGENT and auditor.id.startswith("agent.audit")):
            raise FindingPermissionError("only an independent audit agent or human may audit")
        rep = view.verification
        if verdict is AuditVerdict.ACCEPT_FOR_REVIEW and (
            rep is None or not rep.passed or rep.candidate_digest != view.digest
        ):
            raise FindingError("only a verified, unchanged candidate can be accepted")
        d = AuditDecision(
            id=new_id("aud"), candidate_id=c.id, candidate_digest=view.digest,
            verification_id=rep.id if rep else "none", verdict=verdict, rationale=rationale,
            auditor=auditor.id, auditor_kind=auditor.kind.value, decided_at=utcnow())
        self._record(auditor, AuditAction.FINDING_AUDIT, verdict.value, project_id,
                     c.engagement_id, f"{c.id}:{d.id}", digest=d.digest())
        with self._db.session() as s:
            s.add(AuditDecisionRow(id=d.id, candidate_id=c.id, project_id=project_id,
                                   record_json=d.model_dump(mode="json"), digest=d.digest(),
                                   created_at=d.decided_at))
        self._set_state(c.id, {
            AuditVerdict.ACCEPT_FOR_REVIEW: CandidateState.AUDIT_ACCEPTED,
            AuditVerdict.REJECT: CandidateState.AUDIT_REJECTED,
            AuditVerdict.NEEDS_MORE_EVIDENCE: CandidateState.NEEDS_MORE_EVIDENCE}[verdict])
        return d

    # -------------------------------------------------------------------- review
    def review(self, project_id: str, candidate_id: str, reviewer: Principal, *,
               accept: bool, severity: Severity, severity_justification: str,
               rationale: str) -> CandidateView:
        view = self.get(project_id, candidate_id)
        c = view.candidate
        if reviewer.kind is not PrincipalKind.HUMAN or not reviewer.has_role(Role.REVIEWER):
            raise FindingPermissionError("final findings need a human reviewer")
        if reviewer.id == c.produced_by:
            raise FindingPermissionError("the originating agent cannot confirm its own finding")
        audit = view.audit
        if audit is None or audit.verdict is not AuditVerdict.ACCEPT_FOR_REVIEW:
            raise FindingError("no valid independent audit acceptance for this candidate")
        if audit.auditor == reviewer.id:
            raise FindingPermissionError("the auditor cannot also be the final reviewer")
        if len(severity_justification.strip()) < 20:
            raise FindingError("a severity justification (>= 20 characters) is required")
        if accept:
            # Re-verify at the moment of confirmation: tampering since audit blocks it.
            fresh = self.verify(project_id, candidate_id)
            if not fresh.passed or fresh.candidate_digest != audit.candidate_digest:
                raise FindingError("evidence or candidate changed since audit; re-audit needed")
            g = self._mapping.graph(c.project_id, c.engagement_id)
            ceiling = max_supported_severity(analyze(g, c.feature_ids))
            if _SEV_ORDER.index(severity.value) > _SEV_ORDER.index(ceiling):
                raise FindingError(f"severity {severity.value} exceeds what the evidence "
                                   f"supports ({ceiling})")
        body = FindingBody(
            project_id=c.project_id, engagement_id=c.engagement_id, title=c.title,
            description=f"{c.claim}\n\nSeverity justification: {severity_justification}",
            severity=severity, confidence=c.confidence, evidence_ids=c.evidence_ids,
            limitations=(*c.limitations, c.uncertainty), author_id=c.produced_by,
            ai_assisted=True)
        rev = Review(id=new_id("rev"), subject_type=ReviewSubject.FINDING, subject_id=c.id,
                     subject_digest=body.digest(), reviewer=reviewer,
                     verdict=ReviewVerdict.ACCEPTED if accept else ReviewVerdict.REJECTED,
                     rationale=rationale)
        finding = Finding(id=c.id, body=body, reviews=(rev,),
                          status=FindingStatus.CONFIRMED if accept else FindingStatus.REJECTED)
        state = CandidateState.CONFIRMED if accept else CandidateState.DISMISSED
        self._record(reviewer, AuditAction.FINDING_REVIEW, state.value, project_id,
                     c.engagement_id, c.id, digest=finding.digest(),
                     severity=severity.value, audit_id=audit.id)
        with self._db.session() as s:
            s.add(ConfirmedFindingRow(id=new_id("fnd"), candidate_id=c.id,
                                      project_id=project_id, engagement_id=c.engagement_id,
                                      record_json=finding.model_dump(mode="json"),
                                      created_at=utcnow()))
        self._set_state(c.id, state)
        return self.get(project_id, candidate_id)
