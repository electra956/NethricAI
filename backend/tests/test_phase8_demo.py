"""Phase 8: end-to-end demo workflow, report fidelity, persistence and coverage accuracy.

The workflow is driven through the real HTTP API by distinct people; the browser driver is
the in-process FakeDriver over the lab fixture (the clean-start CLI uses real Chromium).
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from docx import Document

from secassess.api.platform import Platform, build_platform
from secassess.contracts.common import Role
from secassess.contracts.mapping import CoverageState
from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE, create_demo_app
from secassess.labs.demo_fixture_truth import (
    EXPECTED_AUTH_PHASE8,
    EXPECTED_FEATURES_PHASE8,
    EXPECTED_ROLE_ACCESS,
)
from secassess.labs.demo_workflow import PASSWORD, run_demo
from secassess.mapping.accuracy import auth_accuracy, feature_accuracy
from secassess.policy.service import PolicyConfig
from secassess.reporting.docx_report import (
    FINDINGS_HEADING,
    UNCONFIRMED_HEADING,
    docx_text,
    render_docx,
    validate_docx,
)

from .phase3_support import FakeDriver
from .phase5_support import human


def _platform(tmp: Path) -> tuple[Platform, Any]:
    fixture_app, state = create_demo_app()
    plat = build_platform(
        database_url=f"sqlite:///{(tmp / 'demo.db').as_posix()}",
        config=PolicyConfig(workers_enabled=True),
        browser_driver_factory=lambda: FakeDriver(fixture_app),
        checkpoint_path=str(tmp / "ckpt.db"),
    )
    return plat, state


KEY_VARS = ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
            "SECASSESS_AUTH_KEY", "SECASSESS_MASTER_KEY")


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    # Persistent service keys, as a deployment would configure them, so that a rebuilt
    # platform can verify the audit chain and decrypt the vault written by the first one.
    with pytest.MonkeyPatch.context() as mp:
        for k in KEY_VARS:
            mp.setenv(k, secrets.token_hex(32))
        tmp = tmp_path_factory.mktemp("demo")
        plat, state = _platform(tmp)
        out = run_demo(platform=plat, fixture_state=state, workdir=tmp / "out")
        out["_tmp"] = tmp
        out["_plat"] = plat
        yield out


def test_workflow_completes_end_to_end(demo: dict[str, Any]) -> None:
    assert demo["recon_import"]["status"] == "completed"
    assert demo["browser"]["sessions"] == 2
    assert demo["browser"]["blocked_out_of_scope"], "external redirect must be blocked"
    # one follow-up is deliberately rejected, so "partial" is the honest outcome
    assert demo["orchestrator"]["status"] in {"completed", "partial"}
    assert demo["orchestrator"]["grounded_recommendations"] > 0
    assert demo["wave"]["candidates"] > 0
    assert set(demo["wave"]["tasks"].values()) <= {"completed"}
    decisions = demo["review_decisions"]
    assert list(decisions.values()).count("confirm") == 2
    assert "dismiss" in decisions.values()
    assert "needs_more_evidence" in decisions.values()


def test_demo_lab_mapping_matches_ground_truth(demo: dict[str, Any]) -> None:
    plat: Platform = demo["_plat"]
    g = plat.mapping.graph(demo["project_id"], demo["engagement_id"])
    f = feature_accuracy(g, EXPECTED_FEATURES_PHASE8)
    assert f.recall == 1.0 and f.accuracy == 1.0, f
    a = auth_accuracy(g, EXPECTED_AUTH_PHASE8)
    assert a.recall == 1.0 and a.accuracy == 1.0, a
    feats = set(demo["features"])
    for expected in ("Password reset", "Administration", "Login", "User profile"):
        assert expected in feats, (expected, feats)


def test_role_ground_truth_matches_fixture() -> None:
    """The fixture enforces the documented per-role access (deterministic ground truth)."""
    from fastapi.testclient import TestClient

    app, _ = create_demo_app()
    clients: dict[str, TestClient] = {"anonymous": TestClient(app, follow_redirects=False)}
    for user, (pw, role) in FIXTURE_USERS.items():
        c = TestClient(app, follow_redirects=False)
        assert c.post("/login", data={"username": user, "password": pw}).status_code == 303
        assert c.post("/mfa", data={"code": MFA_CODE}).status_code == 303
        clients[role] = c
    for (route, role), status in EXPECTED_ROLE_ACCESS.items():
        assert clients[role].get(route).status_code == status, (route, role)


def test_report_validates_and_matches_records(demo: dict[str, Any]) -> None:
    rep = demo["report"]
    assert rep["validation"]["valid"] is True, rep["validation"]
    assert rep["validation"]["problems"] == []
    assert rep["findings"] == 2
    data = Path(rep["path"]).read_bytes()
    Document(str(rep["path"]))  # opens as a Word document
    lines = docx_text(data)
    text = "\n".join(lines)
    # Separation: confirmed findings under section 6, unconfirmed under section 7 only.
    f_at, u_at = lines.index(FINDINGS_HEADING), lines.index(UNCONFIRMED_HEADING)
    findings_part = "\n".join(lines[f_at:u_at])
    plat: Platform = demo["_plat"]
    pid, eid = demo["project_id"], demo["engagement_id"]
    for v in plat.findings.list_candidates(pid, eid):
        title = v.candidate.title
        if v.state.value == "confirmed":
            assert v.finding is not None and title in findings_part
            assert v.finding["body"]["severity"].upper() in findings_part.upper()
        else:
            assert title not in findings_part
    assert "byte integrity of the stored artifact only" in text
    assert "SIMULATED" in text
    # Protected material never reaches the document.
    for pw, _role in FIXTURE_USERS.values():
        assert pw not in text
    assert PASSWORD not in text
    assert "demo_session=" not in text and "Bearer " not in text


def test_coverage_is_accurate(demo: dict[str, Any]) -> None:
    plat: Platform = demo["_plat"]
    pid, eid = demo["project_id"], demo["engagement_id"]
    items = [i for f in plat.coverage.matrix(pid, eid).features for i in f.items]
    states = [i.effective_state.value for i in items]
    failed = sorted(i.pair.test_case.id for i in items if i.effective_state.value == "failed")
    assert failed == sorted(u.split(":")[0] for u in demo["coverage_updates"]
                            if u.endswith("failed"))
    na = [i for i in items if i.effective_state.value == "not_applicable"]
    assert [i.pair.test_case.id for i in na] == ["TC-AUTH-002"]
    # Independent recount of the published definition: (passed+failed)/(total-n/a).
    num = states.count("passed") + states.count("failed")
    den = len(states) - states.count("not_applicable")
    cov = demo["overview"]["coverage"]["coverage"]
    assert (cov["numerator"], cov["denominator"]) == (num, den)
    text = "\n".join(docx_text(Path(demo["report"]["path"]).read_bytes()))
    assert f"{num}/{den}" in text
    for i in items:  # every failed cell is backed by evidence
        if i.effective_state.value == "failed":
            assert i.record is not None and i.record.evidence_ids


def test_reviewed_results_persist_across_restart(demo: dict[str, Any]) -> None:
    tmp: Path = demo["_tmp"]
    pid, eid = demo["project_id"], demo["engagement_id"]
    plat2, _ = _platform(tmp)  # same DB, same keys (env/key files), fresh process state
    views = plat2.findings.list_candidates(pid, eid)
    assert sum(v.state.value == "confirmed" for v in views) == 2
    assert sum(v.state.value == "dismissed" for v in views) == 1
    reports = plat2.reports.list(pid, eid)
    assert [r["id"] for r in reports] == [demo["report"]["id"]]
    val = plat2.reports.validate(pid, demo["report"]["id"])
    assert val["valid"] is True and val["problems"] == []
    assert plat2.audit_log.verify_all() == []  # signed chain verifies under the same keys


def test_validation_rejects_tampered_or_leaky_documents(demo: dict[str, Any]) -> None:
    plat: Platform = demo["_plat"]
    pid, rid = demo["project_id"], demo["report"]["id"]
    model = plat.reports.model(pid, rid)
    good = plat.reports.download(pid, rid)
    assert validate_docx(good, model) == []
    # A document missing a confirmed finding no longer matches the stored record.
    dropped = model.model_copy(update={"findings": model.findings[1:]})
    assert validate_docx(render_docx(dropped), model)
    # An unconfirmed candidate rendered as a finding is caught.
    u = model.unconfirmed[0]
    promoted = model.model_copy(update={"findings": (*model.findings, model.findings[0]
                                                      .model_copy(update={"title": u.title}))})
    assert any("appears among reviewed findings" in p
               for p in validate_docx(render_docx(promoted), model))
    # Secret-shaped strings in stored text are redacted before they reach the document.
    leaky_f = model.findings[0].model_copy(update={
        "description": "token Bearer abcdefghijklmnop.qrstuv and sk-ABCDEFGHIJKLMNOPQRST"})
    leaky = model.model_copy(update={"findings": (leaky_f, *model.findings[1:])})
    data = render_docx(leaky)
    text = "\n".join(docx_text(data))
    assert "abcdefghijklmnop" not in text and "sk-ABCDEFGHIJKLMNOPQRST" not in text
    assert validate_docx(data, leaky) == []
    # Caller-supplied protected strings are refused.
    assert "protected material present" in validate_docx(good, model, forbidden=("Acme",))


def test_drift_is_detected_after_records_change(demo: dict[str, Any]) -> None:
    # Runs last: mutates coverage after the report was generated.
    plat: Platform = demo["_plat"]
    pid, eid, rid = demo["project_id"], demo["engagement_id"], demo["report"]["id"]
    m = plat.coverage.matrix(pid, eid)
    item = next(i for f in m.features for i in f.items
                if i.effective_state.value == "not_assessed")
    row = plat.users.get_by_email("ana@demo.test")
    assert row is not None
    plat.coverage.update(project_id=pid, engagement_id=eid, feature_id=item.pair.feature_id,
                         test_case_id=item.pair.test_case.id,
                         new_state=CoverageState.NOT_APPLICABLE,
                         actor=human(row.id, Role.ANALYST), reason="Out of scope today")
    val = plat.reports.validate(pid, rid)
    assert val["valid"] is False
    assert any("coverage changed" in p for p in val["problems"])
