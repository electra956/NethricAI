"""Phase 4: test-case catalog integrity, feature-to-test mapping, coverage state machine
and coverage math. Unknown is never 'passed'."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.mapping import (
    ApprovalRequirement,
    CoverageState,
    TestCase,
    TestCaseCatalog,
)
from secassess.coverage.catalog_loader import (
    BASELINE,
    baseline_catalog,
    check_lock,
    load_catalog,
    write_lock,
)
from secassess.coverage.math import rollup, summarize
from secassess.coverage.service import CoverageError, CoveragePermissionError

from .conftest import AGENT, ANALYST, APPROVER, REVIEWER
from .phase4_support import E, P, map_fixture

S = CoverageState
ANALYST2 = Principal(id="h.gina", kind=PrincipalKind.HUMAN,
                     roles=frozenset({Role.ANALYST, Role.ACTION_APPROVER}))


# ------------------------------------------------------------------------ catalog
def test_catalog_is_valid_versioned_and_locked() -> None:
    c = baseline_catalog()
    assert c.version == "1.0.0" and len(c.test_cases) == 31
    areas = {t.objective_area for t in c.test_cases}
    assert {"authentication", "session", "password_reset", "user_profile",
            "api_authorization", "privacy", "business_workflow"} <= areas
    for t in c.test_cases:
        assert t.prerequisites and t.expected_secure_behavior and t.evidence_requirements
        assert t.limitations and t.review_method and t.approval_requirement
        assert all(re.fullmatch(r"CWE-\d+", x) for x in t.cwe)
        assert all(re.fullmatch(r"(A\d\d:2021|API\d{1,2}:2023)", x) for x in t.owasp)
    assert any(not t.cwe for t in c.test_cases)  # references only "when supported"
    assert check_lock(c) == []


def test_content_change_without_version_bump_is_detected(tmp_path: Path) -> None:
    c = baseline_catalog()
    lock = tmp_path / "lock.json"
    write_lock(c, lock)
    first = c.test_cases[0]
    changed = first.model_copy(update={"title": first.title + " (edited)"})
    edited = c.model_copy(update={"test_cases": (changed, *c.test_cases[1:])})
    assert check_lock(edited, lock) == [f"{first.id}: content changed without a version bump"]
    bumped = c.model_copy(update={"test_cases": (
        changed.model_copy(update={"version": "1.0.1"}), *c.test_cases[1:])})
    assert check_lock(bumped, lock) == []


def test_catalog_schema_rejects_payload_fields(tmp_path: Path) -> None:
    data = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
    data["test_cases"][0]["payload"] = "' OR 1=1 --"
    p = tmp_path / "evil.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_catalog(p)
    raw = BASELINE.read_text(encoding="utf-8").lower()
    for marker in ("<script", "union select", "' or 1=1", "../../", "${jndi", "sleep("):
        assert marker not in raw
    assert TestCase.__test__ is False and TestCaseCatalog.__test__ is False


# ------------------------------------------------------------------------ mapping
@pytest.fixture
def mapped() -> Any:
    return map_fixture()


def _feature(m: Any, label: str) -> Any:
    return next(f for f in m.features if f.view.node.label == label)


def _item(f: Any, tc: str) -> Any:
    return next(i for i in f.items if i.pair.test_case.id == tc)


def test_mapping_applicability_and_conditions(mapped: Any) -> None:
    _, _, _, cov = mapped
    m = cov.matrix(P, E)
    login = _feature(m, "Login")
    ids = {i.pair.test_case.id for i in login.items}
    assert {"TC-AUTH-001", "TC-AUTH-002", "TC-AUTH-003", "TC-AUTH-004"} <= ids
    assert _item(login, "TC-AUTH-002").pair.applicability.value == "applicable"
    profile = _feature(m, "User profile")
    prf2 = _item(profile, "TC-PRF-002")
    assert prf2.pair.applicability.value == "conditional"
    assert prf2.pair.unmet == ("no object identifier observed in endpoints",)
    api = _feature(m, "API · items")
    assert {"TC-API-001", "TC-API-003", "TC-API-005"} <= {i.pair.test_case.id for i in api.items}
    # Password-reset objectives only map when a reset feature exists (none in the fixture).
    assert not any(i.pair.test_case.id.startswith("TC-PWR") for f in m.features for i in f.items)


def test_everything_starts_not_assessed(mapped: Any) -> None:
    _, _, _, cov = mapped
    m = cov.matrix(P, E)
    assert m.summary.total > 0 and m.summary.by_state["not_assessed"] == m.summary.total
    assert m.summary.coverage.numerator == 0 and m.summary.pass_rate.value is None
    assert all(f.rollup is S.NOT_ASSESSED for f in m.features if f.items)


# ---------------------------------------------------------------- state machine
def _evidence_for(rig: Any, m: Any, label: str) -> str:
    return str(_feature(m, label).view.evidence_ids[0])


def test_unknown_is_never_passed_and_transitions_are_enforced(mapped: Any) -> None:
    rig, _, _, cov = mapped
    m = cov.matrix(P, E)
    fid = _feature(m, "Login").view.node.id
    ev = _evidence_for(rig, m, "Login")
    up = lambda state, who=ANALYST, **kw: cov.update(  # noqa: E731
        project_id=P, engagement_id=E, feature_id=fid, test_case_id="TC-AUTH-004",
        new_state=state, actor=who, reason=kw.get("reason"),
        evidence_ids=tuple(kw.get("ev", ())))
    with pytest.raises(CoverageError, match="not allowed"):
        up(S.PASSED, reason="looks fine", ev=[ev])  # cannot jump from not_assessed
    with pytest.raises(CoveragePermissionError):
        up(S.PLANNED, who=AGENT)
    with pytest.raises(CoveragePermissionError):
        up(S.PLANNED, who=REVIEWER)
    up(S.PLANNED)
    up(S.IN_PROGRESS)
    with pytest.raises(CoverageError, match="requires a reason"):
        up(S.PASSED, ev=[ev])
    with pytest.raises(CoverageError, match="evidence"):
        up(S.PASSED, reason="cookie flags reviewed")
    with pytest.raises(CoverageError, match="not found"):
        up(S.PASSED, reason="cookie flags reviewed", ev=["evd_doesnotexist"])
    rec = up(S.FAILED, reason="session cookie lacks Secure (HTTP fixture)", ev=[ev])
    assert rec.state is S.FAILED and rec.test_case_version == "1.0.0"
    m = cov.matrix(P, E)
    assert _item(_feature(m, "Login"), "TC-AUTH-004").effective_state is S.FAILED
    assert _feature(m, "Login").rollup is S.FAILED
    hist = cov.history(P, E, fid, "TC-AUTH-004")
    assert [r.state for r in hist] == [S.PLANNED, S.IN_PROGRESS, S.FAILED]
    assert sum(e.action is AuditAction.COVERAGE_UPDATED for e in rig.core.audit.events()) == 3


def test_per_action_approval_requires_independent_approver(mapped: Any) -> None:
    _, _, _, cov = mapped
    m = cov.matrix(P, E)
    fid = _feature(m, "Login").view.node.id
    case = _item(_feature(m, "Login"), "TC-AUTH-002").pair.test_case
    assert case.approval_requirement is ApprovalRequirement.PER_ACTION_APPROVAL
    up = lambda state, who=ANALYST2, reason=None: cov.update(  # noqa: E731
        project_id=P, engagement_id=E, feature_id=fid, test_case_id="TC-AUTH-002",
        new_state=state, actor=who, reason=reason)
    up(S.PLANNED)
    with pytest.raises(CoverageError, match="requires approval"):
        up(S.IN_PROGRESS)
    up(S.PENDING_APPROVAL)
    with pytest.raises(CoveragePermissionError, match="own request"):
        up(S.IN_PROGRESS)  # requester is also an approver: still refused
    with pytest.raises(CoveragePermissionError):
        up(S.IN_PROGRESS, who=ANALYST)  # not an approver
    rec = up(S.IN_PROGRESS, who=APPROVER)
    assert rec.approved_by == APPROVER.id and rec.requested_by == ANALYST2.id


def test_not_applicable_needs_reason_and_is_excluded_from_math(mapped: Any) -> None:
    _, _, _, cov = mapped
    m = cov.matrix(P, E)
    f = _feature(m, "Logout")
    before = m.summary
    with pytest.raises(CoverageError, match="reason"):
        cov.update(project_id=P, engagement_id=E, feature_id=f.view.node.id,
                   test_case_id="TC-AUTH-007", new_state=S.NOT_APPLICABLE, actor=ANALYST,
                   reason=None)
    cov.update(project_id=P, engagement_id=E, feature_id=f.view.node.id,
               test_case_id="TC-AUTH-007", new_state=S.NOT_APPLICABLE, actor=ANALYST,
               reason="client stated logout is out of scope")
    after = cov.matrix(P, E).summary
    assert after.total == before.total and after.in_scope == before.in_scope - 1
    assert _feature(cov.matrix(P, E), "Logout").rollup is S.NOT_APPLICABLE


def test_stale_results_are_downgraded_to_inconclusive(mapped: Any) -> None:
    rig, _, _, cov = mapped
    m = cov.matrix(P, E)
    fid = _feature(m, "Login").view.node.id
    ev = _evidence_for(rig, m, "Login")
    for state, reason, evs in ((S.PLANNED, None, ()), (S.IN_PROGRESS, None, ()),
                               (S.PASSED, "TLS reviewed", (ev,))):
        cov.update(project_id=P, engagement_id=E, feature_id=fid, test_case_id="TC-AUTH-001",
                   new_state=state, actor=ANALYST, reason=reason, evidence_ids=evs)
    item = _item(_feature(cov.matrix(P, E), "Login"), "TC-AUTH-001")
    assert item.effective_state is S.PASSED
    # 1) The evidence bytes are tampered with -> the pass is no longer trusted.
    meta = rig.core.evidence.get(P, ev)
    original = rig.core.evidence._store.get(P, meta.artifact.storage_ref)
    rig.core.evidence._store._tamper_for_tests(meta.artifact.storage_ref, b"x")
    item = _item(_feature(cov.matrix(P, E), "Login"), "TC-AUTH-001")
    assert item.state is S.PASSED and item.effective_state is S.INCONCLUSIVE
    assert "no longer verifies" in (item.stale_reason or "")
    rig.core.evidence._store._tamper_for_tests(meta.artifact.storage_ref, original)
    # 2) The test-case wording changes -> recorded pass no longer applies.
    cat = baseline_catalog()
    tc = next(t for t in cat.test_cases if t.id == "TC-AUTH-001")
    changed = tc.model_copy(update={"version": "1.1.0", "title": tc.title + " v2"})
    cov._catalog = lambda: cat.model_copy(update={"test_cases": tuple(
        changed if t.id == tc.id else t for t in cat.test_cases)})
    item = _item(_feature(cov.matrix(P, E), "Login"), "TC-AUTH-001")
    assert item.effective_state is S.INCONCLUSIVE and "changed" in (item.stale_reason or "")


def test_isolated_lab_only_cases_cannot_start_in_production(mapped: Any) -> None:
    _, _, _, cov = mapped
    cat = baseline_catalog()
    lab_only = cat.test_cases[0].model_copy(
        update={"approval_requirement": ApprovalRequirement.ISOLATED_LAB_ONLY})
    cov._catalog = lambda: cat.model_copy(update={"test_cases": (lab_only,)})
    cov._environment_of = lambda eid: __import__(  # pretend the engagement is production
        "secassess.contracts.engagement", fromlist=["Environment"]).Environment.PRODUCTION
    fid = _feature(cov.matrix(P, E), "Login").view.node.id
    cov.update(project_id=P, engagement_id=E, feature_id=fid, test_case_id=lab_only.id,
               new_state=S.PLANNED, actor=ANALYST, reason=None)
    with pytest.raises(CoverageError, match="isolated-lab"):
        cov.update(project_id=P, engagement_id=E, feature_id=fid, test_case_id=lab_only.id,
                   new_state=S.IN_PROGRESS, actor=ANALYST, reason=None)


def test_unmapped_pairs_are_refused(mapped: Any) -> None:
    _, _, _, cov = mapped
    fid = _feature(cov.matrix(P, E), "Login").view.node.id
    with pytest.raises(CoverageError, match="not mapped"):
        cov.update(project_id=P, engagement_id=E, feature_id=fid, test_case_id="TC-PWR-001",
                   new_state=S.PLANNED, actor=ANALYST, reason=None)


# --------------------------------------------------------------------------- math
def test_coverage_math() -> None:
    states = ([S.PASSED] * 3 + [S.FAILED] * 1 + [S.NOT_APPLICABLE] * 2 + [S.INCONCLUSIVE]
              + [S.BLOCKED] + [S.NOT_ASSESSED] * 2)
    s = summarize(states)
    assert s.total == 10 and sum(s.by_state.values()) == 10
    assert s.in_scope == 8 and s.conclusive == 4 and s.open == 4
    assert (s.coverage.numerator, s.coverage.denominator, s.coverage.value) == (4, 8, 0.5)
    assert (s.pass_rate.numerator, s.pass_rate.denominator, s.pass_rate.value) == (3, 4, 0.75)
    empty = summarize([])
    assert empty.coverage.value is None and empty.pass_rate.value is None
    only_na = summarize([S.NOT_APPLICABLE])
    assert only_na.in_scope == 0 and only_na.coverage.value is None
    # Inconclusive and in-progress results never raise coverage or pass rate.
    assert summarize([S.INCONCLUSIVE, S.IN_PROGRESS]).coverage.value == 0.0
    assert rollup([S.PASSED, S.PASSED]) is S.PASSED
    assert rollup([S.PASSED, S.NOT_ASSESSED]) is S.NOT_ASSESSED
    assert rollup([S.PASSED, S.NOT_APPLICABLE]) is S.PASSED
    assert rollup([S.PASSED, S.FAILED, S.BLOCKED]) is S.FAILED
    assert rollup([S.NOT_APPLICABLE]) is S.NOT_APPLICABLE
    assert rollup([]) is S.NOT_ASSESSED


def test_matrix_totals_are_consistent(mapped: Any) -> None:
    _, _, _, cov = mapped
    m = cov.matrix(P, E)
    login = _feature(m, "Login")
    ev = login.view.evidence_ids[0]
    for state, reason, evs in ((S.PLANNED, None, ()), (S.IN_PROGRESS, None, ()),
                               (S.PASSED, "flags reviewed", (ev,))):
        cov.update(project_id=P, engagement_id=E, feature_id=login.view.node.id,
                   test_case_id="TC-AUTH-005", new_state=state, actor=ANALYST, reason=reason,
                   evidence_ids=evs)
    m = cov.matrix(P, E)
    assert m.summary.total == sum(f.summary.total for f in m.features)
    assert m.summary.total == sum(s.total for s in m.by_area.values())
    assert m.summary.by_state["passed"] == 1
    assert m.summary.coverage.numerator == 1
    assert m.summary.coverage.denominator == m.summary.total
    json.dumps(m.summary.as_dict())  # serialisable for the API


def test_digests_are_stable_across_processes() -> None:
    """Regression: set-valued fields once made digests depend on PYTHONHASHSEED."""
    import os
    import subprocess
    import sys

    code = (
        "import datetime as d, sys; sys.path.insert(0, '.');"
        "from tests.conftest import make_engagement;"
        "from secassess.coverage.catalog_loader import baseline_catalog;"
        "t = d.datetime(2026, 1, 1, tzinfo=d.UTC);"
        "e = make_engagement(window_start=t, window_end=t + d.timedelta(days=9),"
        " approved_at=t);"
        "print(e.digest(), baseline_catalog().test_cases[0].digest())"
    )
    root = Path(__file__).resolve().parents[1]
    outs = {
        subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True,
                       env={**os.environ, "PYTHONHASHSEED": seed}, check=True).stdout
        for seed in ("1", "2", "3")
    }
    assert len(outs) == 1
