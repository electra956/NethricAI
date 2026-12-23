"""Phase 7: specialist reviews, bounded waves, verification, independent audit, review.

Named cases: false positives, duplicate findings, missing evidence, tampering, audit
outage, unauthorized tool use, unsupported conclusions."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pytest

from secassess.contracts.assessment import (
    AuditVerdict,
    CandidateState,
    ImpactAssessment,
    SpecialistDomain,
)
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.finding import Finding, FindingStatus, Severity
from secassess.review.findings import (
    AuditUnavailableError,
    FindingError,
    FindingPermissionError,
    FindingService,
)
from secassess.review.impact import analyze
from secassess.review.specialists import (
    DEFAULT_AGENTS,
    RawCandidate,
    ReviewPacket,
    SessionReviewer,
)
from secassess.review.waves import ReviewWaveRunner, WaveBudget, levels
from secassess.storage.orm import AuditDecisionRow, CandidateFindingRow, EvidenceBlobRow

from .phase6_support import E, OrchRig
from .phase7_support import build_review_rig

D = SpecialistDomain
AUDITOR = Principal(id="agent.audit.independent", kind=PrincipalKind.AGENT)


@pytest.fixture
def rig(tmp_path: Path) -> OrchRig:
    return build_review_rig(tmp_path)


def _wave(rig: OrchRig, runner: ReviewWaveRunner | None = None, **kw: Any) -> dict[str, Any]:
    return (runner or rig.plat.review_waves).run(engagement_id=E, analyst=rig.analyst, **kw)


def _cands(rig: OrchRig) -> dict[str, Any]:
    return {v.candidate.title: v for v in rig.plat.findings.list_candidates(rig.pid, E)}


def _runner(rig: OrchRig, agents: list[Any]) -> ReviewWaveRunner:
    w = rig.plat.review_waves
    r = ReviewWaveRunner(core=rig.plat.core, findings=w._findings, packets=w._packets,
                         audit=rig.plat.audit_log, agents=agents)
    rig.plat.core.gate._handlers["evidence.review"] = r._handle  # same admin-installed slot
    return r


class Agent:
    """Configurable test specialist."""

    def __init__(self, domain: D, fn: Any) -> None:
        self.domain, self._fn = domain, fn

    @property
    def agent_id(self) -> str:
        return f"agent.review.{self.domain.value}"

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        return dict(self._fn(p))


def _cookie_candidate(p: ReviewPacket, **over: Any) -> dict[str, Any]:
    """A well-formed session candidate built from the packet, with overrides."""
    o = next(x for x in p.observations if x["kind"] == "cookie_attributes"
             and x["attributes"]["cookie_name"] == "sid")
    f = next(x for x in p.features if x["type"] == "login")
    base: dict[str, Any] = dict(
        title="Session cookie 'sid' lacks httponly", claim="The sid cookie lacks HttpOnly.",
        claim_key=over.pop("claim_key", "test:sid"), feature_ids=(f["id"],),
        test_case_ids=("TC-AUTH-004",), evidence_ids=(o["evidence_refs"][0],),
        assertions=({"observation_id": o["id"], "attribute": "httponly", "equals": False},),
        severity_proposed="low", severity_justification="Observed Set-Cookie attributes.",
        confidence="medium", uncertainty="Purpose inferred from name.",
        impact=p.impact[f["id"]].model_dump(), limitations=("passive",))
    base.update(over)
    return RawCandidate.model_validate(base).model_dump(mode="json")


# ------------------------------------------------------------ specialist output
def test_specialist_reviews_produce_traceable_candidates(rig: OrchRig) -> None:
    out = _wave(rig)
    assert out["status"] == "completed"
    assert out["levels"][1] == ["privacy", "business_logic"]  # dependency waves
    tasks = {t["domain"]: t for t in out["tasks"]}
    assert set(tasks) == {d.value for d in D} and all(
        t["status"] == "completed" for t in tasks.values())
    assert "isolated-lab" in tasks["server_input"]["missing_evidence"][0]
    assert tasks["server_input"]["candidates"] == []  # never guessed
    cands = rig.plat.findings.list_candidates(rig.pid, E)
    assert {v.candidate.domain for v in cands} >= {D.AUTHENTICATION, D.SESSION, D.API,
                                                  D.CONFIGURATION, D.PRIVACY}
    for v in cands:
        c = v.candidate
        assert v.state is CandidateState.VERIFIED, v.verification
        assert c.produced_by == f"agent.review.{c.domain.value}"
        assert c.evidence_ids and c.assertions and c.uncertainty and c.wave_id == out["wave_id"]
        assert {ch.name for ch in v.verification.checks} >= {
            "provenance", "scope_binding", "byte_integrity", "sufficiency", "objective",
            "assertions", "support", "record_integrity"}
    # No unapproved action: the only decisions are the analyst imports and the wave itself.
    caps = {e.details.get("capability") for e in rig.plat.audit_log.events(project_id=rig.pid)
            if e.action is AuditAction.POLICY_DECISION}
    assert caps <= {"inventory.import", "evidence.review"}


def test_wave_is_itself_an_approved_action(tmp_path: Path) -> None:
    rig = build_review_rig(tmp_path)
    agent = Principal(id="agent.x", kind=PrincipalKind.AGENT, roles=frozenset({Role.ANALYST}))
    with pytest.raises(PermissionError):
        rig.plat.review_waves.run(engagement_id=E, analyst=agent)
    rig2 = build_review_rig(tmp_path / "noenable")
    rig2.plat.core.capabilities._enabled.discard("evidence.review")
    out = _wave(rig2)
    assert out["status"] == "denied" and "capability_not_enabled" in out["reasons"]


# ---------------------------------------------------------------- bounded waves
def test_bounded_parallelism_timeouts_dependencies_and_budget(rig: OrchRig) -> None:
    active, peak, lock = [0], [0], threading.Lock()

    def tracked(sleep: float, payload: Any = None) -> Any:
        def fn(p: ReviewPacket) -> Any:
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            try:
                end = time.monotonic() + sleep
                while time.monotonic() < end and not p.should_stop():
                    time.sleep(0.02)
                return payload(p) if payload else {"candidates": []}
            finally:
                with lock:
                    active[0] -= 1
        return fn

    agents = [Agent(D.AUTHENTICATION, tracked(0.3)), Agent(D.SESSION, tracked(5.0)),
              Agent(D.CONFIGURATION, tracked(0.3)), Agent(D.API, tracked(0.3)),
              Agent(D.AUTHORIZATION, tracked(0.3)),
              Agent(D.BUSINESS_LOGIC, tracked(0.0)),
              Agent(D.PRIVACY, tracked(0.0, lambda p: {"candidates": [
                  _cookie_candidate(p, claim_key=f"k{i}") for i in range(4)]}))]
    r = _runner(rig, agents)
    out = _wave(rig, r, budget=WaveBudget(max_parallel=2, task_timeout_s=1.0,
                                          max_candidates=2))
    t = {x["domain"]: x for x in out["tasks"]}
    assert peak[0] <= 2  # bounded parallelism
    assert t["session"]["status"] == "timed_out"
    assert t["business_logic"]["status"] == "skipped"  # depends on the timed-out session task
    assert t["business_logic"]["reason"] == "dependency not completed"
    assert len(t["privacy"]["candidates"]) == 2 and "budget" in t["privacy"]["reason"]
    with pytest.raises(ValueError, match="cycle"):
        levels([D.API, D.PRIVACY], {D.API: (D.PRIVACY,), D.PRIVACY: (D.API,)})


def test_cancellation_discards_running_results(rig: OrchRig) -> None:
    def cancel_then_report(p: ReviewPacket) -> Any:
        rig.plat.core.cancellation.cancel_engagement(E)
        return {"candidates": [_cookie_candidate(p)]}

    r = _runner(rig, [Agent(D.SESSION, cancel_then_report),
                      Agent(D.BUSINESS_LOGIC, lambda p: {"candidates": []}),
                      Agent(D.AUTHORIZATION, lambda p: {"candidates": []})])
    out = _wave(rig, r, budget=WaveBudget(max_parallel=1))
    assert out["status"] == "cancelled"
    t = {x["domain"]: x for x in out["tasks"]}
    assert t["session"]["status"] == "cancelled" and t["session"]["candidates"] == []
    assert rig.plat.findings.list_candidates(rig.pid, E) == []


# ------------------------------------------------------------------ named cases
def test_unauthorized_tool_use_is_rejected(rig: OrchRig) -> None:
    r = _runner(rig, [
        Agent(D.API, lambda p: {"candidates": [], "tool_calls": [{"name": "shell"}]}),
        Agent(D.SESSION, lambda p: {"candidates": [{**_cookie_candidate(p),
                                                    "execute": "curl evil.example"}]}),
        Agent(D.CONFIGURATION, lambda p: {"candidates": [], "actions": [
            {"capability": "mapping.http_fetch", "target": "https://evil.example"}]}),
    ])
    before = len(rig.plat.audit_log.events())
    out = _wave(rig, r)
    t = {x["domain"]: x for x in out["tasks"]}
    assert t["api"]["status"] == "invalid" and "tool_calls" in t["api"]["reason"]
    assert t["session"]["status"] == "invalid" and t["configuration"]["status"] == "invalid"
    new = rig.plat.audit_log.events()[before:]
    assert not any(e.action is AuditAction.POLICY_DECISION
                   and e.details.get("capability") != "evidence.review" for e in new)
    assert not any(e.action is AuditAction.EXECUTION_STARTED
                   and e.details.get("capability") != "evidence.review" for e in new)
    assert rig.plat.findings.list_candidates(rig.pid, E) == []


def test_false_positive_is_rejected(rig: OrchRig) -> None:
    def wrong(p: ReviewPacket) -> Any:  # claims the HttpOnly pre-MFA cookie lacks HttpOnly
        o = next(x for x in p.observations if x["kind"] == "cookie_attributes"
                 and x["attributes"]["cookie_name"] == "demo_pre_mfa")
        return {"candidates": [_cookie_candidate(p, evidence_ids=(o["evidence_refs"][0],),
                                                 assertions=({"observation_id": o["id"],
                                                              "attribute": "httponly",
                                                              "equals": False},))]}

    _wave(rig, _runner(rig, [Agent(D.SESSION, wrong)]))
    v = rig.plat.findings.list_candidates(rig.pid, E)[0]
    assert v.state is CandidateState.REJECTED
    bad = {c.name: c.detail for c in v.verification.checks if not c.ok}
    assert set(bad) == {"assertions"} and "is True, not False" in bad["assertions"]


def test_duplicate_findings_are_merged(rig: OrchRig) -> None:
    _wave(rig)
    n = len(rig.plat.findings.list_candidates(rig.pid, E))
    out = _wave(rig)
    assert len(rig.plat.findings.list_candidates(rig.pid, E)) == n
    assert all(t["candidates"] == [] for t in out["tasks"])
    merged = [m for t in out["tasks"] for m in t["merged"]]
    assert len(merged) == n
    v = rig.plat.findings.get(rig.pid, merged[0])
    assert v.candidate.sightings == 2 and v.state is CandidateState.VERIFIED


def test_missing_and_mismatched_evidence_is_rejected(rig: OrchRig) -> None:
    def bad(p: ReviewPacket) -> Any:
        other = next(x for x in p.observations if x["kind"] == "security_header")
        cookie = next(x for x in p.observations if x["kind"] == "cookie_attributes"
                      and x["attributes"]["cookie_name"] == "sid")
        wrong_ev = next(e for x in p.observations for e in x["evidence_refs"]
                        if e not in cookie["evidence_refs"])
        return {"candidates": [
            _cookie_candidate(p, claim_key="nonexistent", evidence_ids=("evd_missing",)),
            _cookie_candidate(p, claim_key="other-evidence", evidence_ids=(wrong_ev,)),
            _cookie_candidate(p, claim_key="wrong-kind", assertions=(
                {"observation_id": other["id"], "attribute": "state",
                 "equals": other["attributes"]["state"]},),
                evidence_ids=(other["evidence_refs"][0],)),
        ]}

    _wave(rig, _runner(rig, [Agent(D.SESSION, bad)]))
    by_key = {v.candidate.claim_key: v for v in rig.plat.findings.list_candidates(rig.pid, E)}
    fails = {k: {c.name for c in v.verification.checks if not c.ok} for k, v in by_key.items()}
    assert all(v.state is CandidateState.REJECTED for v in by_key.values())
    assert {"provenance", "byte_integrity"} <= fails["nonexistent"]
    assert "scope_binding" in fails["other-evidence"]  # observation not in cited evidence
    assert "sufficiency" in fails["wrong-kind"]  # header evidence cannot support TC-AUTH-004


def test_unsupported_conclusions_are_rejected(rig: OrchRig) -> None:
    def overreach(p: ReviewPacket) -> Any:
        imp = ImpactAssessment(roles=("admin",), reachability="observed",
                               unauthenticated_reachable=True).model_dump()
        return {"candidates": [_cookie_candidate(
            p, title="Session cookie flaw enables account takeover", impact=imp,
            severity_proposed="high",
            severity_justification="Attackers can chain this into full compromise.")]}

    _wave(rig, _runner(rig, [Agent(D.SESSION, overreach)]))
    v = rig.plat.findings.list_candidates(rig.pid, E)[0]
    support = next(c for c in v.verification.checks if c.name == "support")
    assert v.state is CandidateState.REJECTED and not support.ok
    for frag in ("roles ['admin'] not observed", "reachability claimed but not observed",
                 "unauthenticated reachability", "unsupported conclusion",
                 "severity high exceeds"):
        assert frag in support.detail, (frag, support.detail)


def test_tampering_blocks_confirmation(rig: OrchRig) -> None:
    _wave(rig)
    fs = rig.plat.findings
    v = _cands(rig)["Session cookie 'sid' lacks httponly, samesite"]
    cid = v.candidate.id
    fs.audit_decision(rig.pid, cid, AUDITOR, AuditVerdict.ACCEPT_FOR_REVIEW, "evidence sound")
    # 1) Evidence bytes tampered after audit: confirmation re-verifies and refuses.
    ev = rig.plat.core.evidence.get(rig.pid, v.candidate.evidence_ids[0])
    with rig.plat.db.session() as s:
        blob = s.get(EvidenceBlobRow, ev.artifact.storage_ref)
        original, blob.data = blob.data, b"tampered"
    with pytest.raises(FindingError, match="changed since audit"):
        fs.review(rig.pid, cid, rig.approver, accept=True, severity=Severity.LOW,
                  severity_justification="Observed cookie flags only; low impact.",
                  rationale="ok")
    with rig.plat.db.session() as s:
        s.get(EvidenceBlobRow, ev.artifact.storage_ref).data = original
    # 2) Candidate record edited in the database: record integrity fails.
    with rig.plat.db.session() as s:
        row = s.get(CandidateFindingRow, cid)
        row.record_json = {**row.record_json, "severity_proposed": "low",
                           "title": "Session cookie 'sid' lacks httponly (edited)"}
    rep = fs.verify(rig.pid, cid)
    assert not next(c for c in rep.checks if c.name == "record_integrity").ok
    # 3) An audit decision edited in the database is no longer effective.
    v2 = _cands(rig)["Login form submits credentials over cleartext HTTP"]
    d = fs.audit_decision(rig.pid, v2.candidate.id, AUDITOR, AuditVerdict.REJECT, "weak evidence")
    with rig.plat.db.session() as s:
        r = s.get(AuditDecisionRow, d.id)
        r.record_json = {**r.record_json, "verdict": "accept_for_review"}
    assert fs.effective_audit(v2.candidate.id) is None
    with pytest.raises(FindingError, match="no valid independent audit"):
        fs.review(rig.pid, v2.candidate.id, rig.approver, accept=True, severity=Severity.LOW,
                  severity_justification="Credentials over HTTP in the lab only.",
                  rationale="ok")


def test_audit_outage_fails_closed(rig: OrchRig) -> None:
    _wave(rig)
    fs = rig.plat.findings
    v = _cands(rig)["Session cookie 'sid' lacks httponly, samesite"]

    class DownAudit:
        def __init__(self, inner: Any) -> None:
            self.inner = inner

        def append(self, **kw: Any) -> Any:
            raise ConnectionError("audit store unreachable")

        def events(self) -> Any:
            return self.inner.events()

    down = FindingService(db=rig.plat.db, audit=DownAudit(rig.plat.audit_log),
                          evidence=rig.plat.core.evidence, observations=rig.plat.observations,
                          mapping=rig.plat.mapping, engagements=rig.plat.core.engagements)
    for call in (lambda: down.verify(rig.pid, v.candidate.id),
                 lambda: down.audit_decision(rig.pid, v.candidate.id, AUDITOR,
                                             AuditVerdict.ACCEPT_FOR_REVIEW, "looks fine")):
        with pytest.raises(AuditUnavailableError):
            call()
    assert fs.get(rig.pid, v.candidate.id).state is CandidateState.VERIFIED  # unchanged
    assert fs.effective_audit(v.candidate.id) is None
    # A wave during an outage records nothing and says so.
    r = _runner(rig, [SessionReviewer()])
    r._findings = down
    out = _wave(rig, r)
    t = next(x for x in out["tasks"] if x["domain"] == "session")
    assert t["status"] == "failed" and "audit log unavailable" in t["reason"]


def test_independent_audit_and_reviewer_control_confirmation(rig: OrchRig) -> None:
    _wave(rig)
    fs = rig.plat.findings
    v = _cands(rig)["Login form submits credentials over cleartext HTTP"]
    cid, origin = v.candidate.id, v.candidate.produced_by
    originating = Principal(id=origin, kind=PrincipalKind.AGENT,
                            roles=frozenset({Role.ANALYST, Role.REVIEWER}))
    with pytest.raises(FindingPermissionError, match="originating agent"):
        fs.audit_decision(rig.pid, cid, originating, AuditVerdict.ACCEPT_FOR_REVIEW, "mine")
    with pytest.raises(FindingPermissionError):
        fs.audit_decision(rig.pid, cid, rig.analyst, AuditVerdict.ACCEPT_FOR_REVIEW, "analyst")
    with pytest.raises(FindingError, match="no valid independent audit"):
        fs.review(rig.pid, cid, rig.approver, accept=True, severity=Severity.LOW,
                  severity_justification="Credentials over HTTP in the lab.", rationale="r")
    fs.audit_decision(rig.pid, cid, AUDITOR, AuditVerdict.ACCEPT_FOR_REVIEW,
                      "provenance and assertions verified")
    with pytest.raises(FindingPermissionError, match="final findings need a human reviewer"):
        fs.review(rig.pid, cid, originating, accept=True, severity=Severity.LOW,
                  severity_justification="I confirm my own finding here.", rationale="r")
    with pytest.raises(FindingError, match="severity justification"):
        fs.review(rig.pid, cid, rig.approver, accept=True, severity=Severity.LOW,
                  severity_justification="ok", rationale="r")
    with pytest.raises(FindingError, match="exceeds what the evidence supports"):
        fs.review(rig.pid, cid, rig.approver, accept=True, severity=Severity.CRITICAL,
                  severity_justification="Feels critical to me, honestly.", rationale="r")
    out = fs.review(rig.pid, cid, rig.approver, accept=True, severity=Severity.LOW,
                    severity_justification="Lab loopback only; credentials over HTTP observed.",
                    rationale="Evidence and audit reviewed independently.")
    assert out.state is CandidateState.CONFIRMED
    finding = Finding.model_validate(out.finding)
    assert finding.status is FindingStatus.CONFIRMED
    assert finding.body.author_id == origin and finding.reviews[0].reviewer.id == rig.approver.id
    assert "Severity justification" in finding.body.description
    # A later duplicate sighting never reopens a confirmed finding.
    _wave(rig)
    assert fs.get(rig.pid, cid).state is CandidateState.CONFIRMED
    # Human auditor cannot also be the final reviewer.
    v2 = _cands(rig)["Session cookie 'sid' lacks httponly, samesite"]
    fs.audit_decision(rig.pid, v2.candidate.id, rig.approver, AuditVerdict.ACCEPT_FOR_REVIEW,
                      "human audit")
    with pytest.raises(FindingPermissionError, match="auditor cannot also be"):
        fs.review(rig.pid, v2.candidate.id, rig.approver, accept=True, severity=Severity.LOW,
                  severity_justification="Observed cookie flags only.", rationale="r")
    fs.review(rig.pid, v2.candidate.id, rig.admin, accept=False, severity=Severity.INFO,
              severity_justification="Purpose of the cookie is unclear; dismiss.",
              rationale="insufficient impact")
    assert fs.get(rig.pid, v2.candidate.id).state is CandidateState.DISMISSED


def test_impact_analysis_uses_observed_facts_only(tmp_path: Path) -> None:
    from .phase4_support import P, map_fixture

    _rig, _state, mapping, _cov = map_fixture()
    g = mapping.graph(P, "eng-lab")
    feats = {v.node.label: v.node.id for v in mapping.features(g)}
    login = analyze(g, [feats["Login"]])
    assert login.reachability == "observed" and login.unauthenticated_reachable
    assert "credentials" in login.data_categories and login.workflows
    profile = analyze(g, [feats["User profile"]])
    assert set(profile.roles) == {"user", "admin"} and not profile.unauthenticated_reachable
    imported = analyze(g, [feats["Administration"]])  # only known from a JS reference
    assert imported.reachability == "not_established" and imported.assumptions


def test_default_agents_cover_all_domains() -> None:
    assert {a.domain for a in DEFAULT_AGENTS} == set(D)
