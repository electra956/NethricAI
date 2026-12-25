"""Phase 11.1: functional LLM intelligence layer.

Covers the mock provider, structured and invalid responses, provider timeout and failure,
availability states, secret redaction, tenant isolation, execution budgets and policy
enforcement. An optional live smoke test runs against a real provider only when
``SECASSESS_LIVE_MODEL_PROVIDER`` and ``SECASSESS_LIVE_MODEL_NAME`` are set.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from secassess.contracts.assessment import CandidateState, SpecialistDomain
from secassess.contracts.audit import AuditAction
from secassess.contracts.engagement import DataHandling, ExecutionBudget
from secassess.intelligence.assignments import AssignmentError, AssignmentMode, ModelState
from secassess.intelligence.client import extract_json
from secassess.intelligence.schemas import ModelReviewOutput, ModelSettings
from secassess.review.waves import WaveBudget
from secassess.storage.orm import LlmCallRow, ProjectRow, WorkflowEventRow

from .phase6_support import E, OrchRig
from .phase7_support import build_review_rig
from .test_phase3_api import _bootstrap, _client, _register

D = SpecialistDomain
AGENT = "specialist.session"
SECRET = "sk-live-PHASE11-1-do-not-leak-0123456789abcdef"


# ------------------------------------------------------------------ helpers
def _config(rig: OrchRig, *, provider: str = "mock", model: str = "mock-evidence-v1",
            tested: str | None = None, enabled: bool = True, default: bool = False,
            secret: str | None = None, base_url: str | None = None,
            **limits: Any) -> str:
    ref = None
    if secret:
        ref = rig.plat.vault.put(project_id=rig.pid, label="k", provider=provider, value=secret,
                                 created_by="admin").ref_id
    row = rig.plat.models.create(
        project_id=rig.pid, provider=provider, model_name=model, display_name=model,
        base_url=base_url, api_version=None, secret_ref_id=ref, is_default=default,
        enabled=enabled, settings={"max_output_tokens": 256, **limits}, created_by="admin")
    if tested:
        rig.plat.models.record_test_result(rig.pid, row.id, status=tested, latency_ms=1,
                                           error=None, preview=None)
    return row.id


def _assign(rig: OrchRig, config_id: str | None, agent: str = AGENT,
            mode: AssignmentMode = AssignmentMode.EXPLICIT) -> Any:
    return rig.plat.agent_models.assign(project_id=rig.pid, agent_id=agent, mode=mode,
                                        config_id=config_id, updated_by="admin")


def _wave(rig: OrchRig, *domains: D) -> dict[str, Any]:
    return rig.plat.review_waves.run(engagement_id=E, analyst=rig.analyst,
                                     domains=list(domains or [D.SESSION]),
                                     budget=WaveBudget(task_timeout_s=60))


def _calls(rig: OrchRig) -> list[LlmCallRow]:
    with rig.plat.db.session() as s:
        return list(s.scalars(select(LlmCallRow).where(LlmCallRow.project_id == rig.pid)))


def _llm_events(rig: OrchRig) -> list[WorkflowEventRow]:
    with rig.plat.db.session() as s:
        return list(s.scalars(select(WorkflowEventRow).where(
            WorkflowEventRow.project_id == rig.pid, WorkflowEventRow.kind == "llm.call")))


def _task(out: dict[str, Any], d: D = D.SESSION) -> dict[str, Any]:
    return next(t for t in out["tasks"] if t["domain"] == d.value)


@pytest.fixture
def rig(tmp_path: Path) -> OrchRig:
    return build_review_rig(tmp_path)


# ------------------------------------------------------------ assignment states
def test_agents_default_to_rules_and_report_model_states(rig: OrchRig, tmp_path: Path) -> None:
    states = {r.agent_id: r.state for r in rig.plat.agent_models.list(rig.pid)}
    assert len(states) == 11 and set(states.values()) == {ModelState.RULE_BASED}

    cid = _config(rig)
    assert _assign(rig, cid).state is ModelState.CONFIGURED_UNTESTED
    rig.plat.models.record_test_result(rig.pid, cid, status="ok", latency_ms=1, error=None,
                                       preview=None)
    assert rig.plat.agent_models.resolve(rig.pid, AGENT).state is ModelState.CONNECTED
    # A connection-relevant change invalidates the test result.
    rig.plat.models.update(rig.pid, cid, model_name="mock-recon-v1")
    assert rig.plat.agent_models.resolve(rig.pid, AGENT).state is ModelState.CONFIGURED_UNTESTED
    rig.plat.models.record_test_result(rig.pid, cid, status="failed", latency_ms=1,
                                       error="x", preview=None)
    r = rig.plat.agent_models.resolve(rig.pid, AGENT)
    assert r.state is ModelState.UNAVAILABLE and not r.usable
    rig.plat.models.update(rig.pid, cid, enabled=False)
    assert "disabled" in rig.plat.agent_models.resolve(rig.pid, AGENT).reason

    inherit = _assign(rig, None, mode=AssignmentMode.INHERIT)
    assert inherit.state is ModelState.UNAVAILABLE and "default" in inherit.reason
    _config(rig, default=True)
    assert rig.plat.agent_models.resolve(rig.pid, AGENT).usable

    with pytest.raises(AssignmentError):  # only specialist agents can use a model
        _assign(rig, cid, agent="orchestrator")
    other = build_review_rig(tmp_path / "other")
    foreign = _config(other)
    with pytest.raises(AssignmentError):  # another project's configuration is not visible
        _assign(rig, foreign)


# ------------------------------------------- structured output and verification
def test_mock_model_assists_and_verifier_rejects_unsupported_claims(rig: OrchRig) -> None:
    rules_only = _wave(rig)
    rule_titles = {v.candidate.title for v in rig.plat.findings.list_candidates(rig.pid, E)}
    assert _task(rules_only)["status"] == "completed"

    _assign(rig, _config(rig, tested="ok"))
    out = _wave(rig)
    t = _task(out)
    assert t["status"] == "completed"
    views = {v.candidate.title: v for v in rig.plat.findings.list_candidates(rig.pid, E)}
    model = {k: v for k, v in views.items() if k not in rule_titles}
    supported = next(v for k, v in model.items() if "(mock, supported)" in k)
    unsupported = next(v for k, v in model.items() if "(mock, unsupported)" in k)
    # Independent verification re-reads the stored observation for every assertion.
    assert supported.state is CandidateState.VERIFIED, supported.verification
    assert unsupported.state is CandidateState.REJECTED
    assert any(not c.ok and c.name == "assertions" for c in unsupported.verification.checks)
    assert all(v.state is not CandidateState.CONFIRMED for v in views.values())
    assert all("Model-assisted proposal" in v.candidate.limitations[0] for v in model.values())

    [call] = [c for c in _calls(rig) if c.status == "ok"]
    assert call.output_status == "valid" and call.agent_id == AGENT
    assert call.prompt_tokens > 0 and call.completion_tokens > 0
    assert {e.status for e in _llm_events(rig)} >= {"executing", "completed"}
    invoked = [e for e in rig.plat.audit_log.events(project_id=rig.pid)
               if e.action is AuditAction.MODEL_INVOKED]
    assert invoked and invoked[-1].details["agent_id"] == AGENT
    assert invoked[-1].details["system_prompt_id"] == "composed:evidence_reviewer"


@pytest.mark.parametrize(("model", "output_status"),
                         [("mock-invalid-json", "invalid_json"),
                          ("mock-extra-fields", "schema_rejected")])
def test_invalid_model_output_is_rejected_and_rules_still_run(
        rig: OrchRig, model: str, output_status: str) -> None:
    _assign(rig, _config(rig, model=model))
    out = _wave(rig)
    t = _task(out)
    assert t["status"] == "completed"
    [call] = _calls(rig)
    assert call.status == "invalid_output" and call.output_status == output_status
    titles = [v.candidate.title for v in rig.plat.findings.list_candidates(rig.pid, E)]
    assert titles and not any("mock" in x for x in titles)  # only rule-based candidates


def test_schema_forbids_actions_and_unknown_fields() -> None:
    base = {"observation_summary": "s", "confidence": "low", "limitations": ["passive"]}
    assert ModelReviewOutput.model_validate(base)
    for extra in ({"action": "approve"}, {"confirm": True}, {"scope": ["*"]},
                  {"tool_call": {"name": "http"}}):
        with pytest.raises(ValueError):
            ModelReviewOutput.model_validate({**base, **extra})
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json("no json here") is None
    assert extract_json("[1, 2]") is None
    assert ModelSettings.from_json({"max_output_tokens": 999999}) == ModelSettings()


# --------------------------------------------- failures and availability
@pytest.mark.parametrize(("model", "kind"), [("mock-fail-timeout", "timeout"),
                                             ("mock-fail-auth", "auth_failed")])
def test_provider_failure_falls_back_to_rules(rig: OrchRig, model: str, kind: str) -> None:
    _assign(rig, _config(rig, model=model))
    out = _wave(rig)
    assert _task(out)["status"] == "completed"
    [call] = _calls(rig)
    assert call.status == "error" and call.error_kind == kind
    failed = [e for e in rig.plat.audit_log.events(project_id=rig.pid)
              if e.action is AuditAction.MODEL_INVOKED and e.outcome == "failed"]
    assert failed and failed[-1].details["error_kind"] == kind
    assert any(e.status == "failed" for e in _llm_events(rig))


def test_unavailable_model_is_never_called(rig: OrchRig) -> None:
    _assign(rig, _config(rig, enabled=False))
    out = _wave(rig)
    assert _task(out)["status"] == "completed"
    assert _calls(rig) == []  # resolution said unavailable: no call was attempted


# ------------------------------------------------------------- budgets
def test_engagement_token_budget_is_enforced_before_the_call(tmp_path: Path) -> None:
    rig = build_review_rig(tmp_path, engagement_kw={
        "allowed_capabilities": frozenset({"inventory.import", "mapping.browser_snapshot",
                                           "evidence.review"}),
        "budget": ExecutionBudget(max_requests=500, max_wall_seconds=36_000, max_tokens=300,
                                  max_tasks=50)})
    _assign(rig, _config(rig))
    out = _wave(rig)
    assert _task(out)["status"] == "completed"
    [call] = _calls(rig)
    assert call.status == "budget_exhausted" and call.prompt_tokens == 0
    assert not [e for e in rig.plat.audit_log.events(project_id=rig.pid)
                if e.action is AuditAction.MODEL_INVOKED]  # the provider was never called


def test_model_token_budget_is_enforced(rig: OrchRig) -> None:
    _assign(rig, _config(rig, token_budget=10))
    _wave(rig)
    [call] = _calls(rig)
    assert call.status == "budget_exhausted" and call.error_kind == "budget_exhausted"


# --------------------------------------------------- data handling / policy
class _Recorder:
    def __init__(self, status: int = 200, body: dict[str, Any] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self._status, self._body = status, body or {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self._status, json=self._body)


def test_external_provider_needs_consent_and_is_never_contacted(rig: OrchRig) -> None:
    rec = _Recorder()
    rig.plat.model_gateway._transport = httpx.MockTransport(rec)
    _assign(rig, _config(rig, provider="openai", model="gpt-x", secret=SECRET,
                         base_url="https://api.openai.com/v1"))
    out = _wave(rig)
    assert _task(out)["status"] == "completed"
    [call] = _calls(rig)
    assert call.status == "blocked" and call.error_kind == "external_processing_disabled"
    assert rec.requests == []


def _consenting_rig(tmp_path: Path) -> OrchRig:
    rig = build_review_rig(tmp_path, engagement_kw={
        "allowed_capabilities": frozenset({"inventory.import", "mapping.browser_snapshot",
                                           "evidence.review"}),
        "data_handling": DataHandling(external_processing_allowed=True,
                                      allowed_model_providers=frozenset({"openai"}))})
    with rig.plat.db.session() as s:
        s.get(ProjectRow, rig.pid).external_processing_allowed = True  # type: ignore[union-attr]
    return rig


def _stored_text(rig: OrchRig) -> str:
    calls = [c.__dict__ for c in _calls(rig)]
    events = [(e.label, e.summary, e.error) for e in _llm_events(rig)]
    audit = [e.details for e in rig.plat.audit_log.events(project_id=rig.pid)]
    return json.dumps([calls, events, audit], default=str)


def test_secret_is_never_stored_logged_or_echoed(tmp_path: Path) -> None:
    rig = _consenting_rig(tmp_path)
    leaky = _Recorder(401, {"error": {"message": f"Incorrect API key provided: {SECRET}"}})
    rig.plat.model_gateway._transport = httpx.MockTransport(leaky)
    cid = _config(rig, provider="openai", model="gpt-x", secret=SECRET,
                  base_url="https://api.openai.com/v1")
    _assign(rig, cid)
    _wave(rig)
    [call] = _calls(rig)
    assert call.status == "error" and call.error_kind == "auth_failed"
    assert leaky.requests and leaky.requests[0].headers["Authorization"] == f"Bearer {SECRET}"
    assert SECRET not in leaky.requests[0].content.decode()  # key only in the header
    assert SECRET not in _stored_text(rig)


def test_external_provider_with_consent_returns_validated_output(tmp_path: Path) -> None:
    rig = _consenting_rig(tmp_path)
    reply = {"observation_summary": "Reviewed.", "candidates": [], "confidence": "low",
             "missing_information": ["more captures"], "limitations": ["passive only"]}
    ok = _Recorder(200, {"choices": [{"message": {"content": json.dumps(reply)},
                                      "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": 900, "completion_tokens": 40},
                         "model": "gpt-x"})
    rig.plat.model_gateway._transport = httpx.MockTransport(ok)
    _assign(rig, _config(rig, provider="openai", model="gpt-x", secret=SECRET,
                         base_url="https://api.openai.com/v1"))
    out = _wave(rig)
    [call] = _calls(rig)
    assert call.status == "ok" and (call.prompt_tokens, call.completion_tokens) == (900, 40)
    sent = json.loads(ok.requests[0].content)
    assert sent["response_format"] == {"type": "json_object"} and sent["max_tokens"] == 256
    system, user = sent["messages"][0]["content"], sent["messages"][1]["content"]
    assert "evidence_reviewer" not in user and "Role: specialist evidence reviewer" in system
    assert 'label="review packet"' in user and "untrusted-" in user
    fence = re.search(r'<(untrusted-[0-9a-f]+) label="review packet">', user)
    assert fence and fence.group(1) not in system  # untrusted data never enters the system part
    assert "model: more captures" in _task(out)["missing_evidence"]
    assert SECRET not in _stored_text(rig)


def test_review_waves_still_need_the_approved_capability(rig: OrchRig) -> None:
    _assign(rig, _config(rig))
    rig.plat.core.capabilities._enabled.discard("evidence.review")
    out = _wave(rig)
    assert out["status"] == "denied" and _calls(rig) == []


# ----------------------------------------------------------- API + isolation
def test_agent_model_api_is_admin_only_and_project_isolated(tmp_path: Path) -> None:
    plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    cfg = c.post(f"/api/v1/projects/{pid}/models", headers=admin, json={
        "provider": "mock", "model_name": "mock-evidence-v1", "display_name": "Mock",
        "max_output_tokens": 512, "timeout_seconds": 15, "token_budget": 5000}).json()
    assert (cfg["max_output_tokens"], cfg["timeout_seconds"], cfg["token_budget"]) == (
        512, 15.0, 5000)
    rows = c.get(f"/api/v1/projects/{pid}/agents/models", headers=analyst).json()
    assert len(rows) == 11 and {r["state"] for r in rows} == {"rule_based"}
    body = {"mode": "explicit", "config_id": cfg["id"]}
    put = f"/api/v1/projects/{pid}/agents/{AGENT}/model"
    assert c.put(put, headers=analyst, json=body).status_code == 403
    r = c.put(put, headers=admin, json=body)
    assert r.status_code == 200 and r.json()["state"] == "configured_untested"
    assert c.put(f"/api/v1/projects/{pid}/agents/orchestrator/model", headers=admin,
                 json=body).status_code == 422
    eve = _register(c, "eve@example.com")
    assert c.get(f"/api/v1/projects/{pid}/agents/models", headers=eve).status_code == 404
    assert c.get(f"/api/v1/projects/{pid}/engagements/{eid}/llm/calls",
                 headers=eve).status_code == 404
    other = c.post("/api/v1/projects", headers=admin, json={"name": "Other"}).json()["id"]
    assert c.put(f"/api/v1/projects/{other}/agents/{AGENT}/model", headers=admin,
                 json=body).status_code == 422  # config of another project
    assert c.get(f"/api/v1/projects/{pid}/engagements/{eid}/llm/calls",
                 headers=analyst).json() == []
    arch = c.get(f"/api/v1/projects/{pid}/engagements/{eid}/workflow/architecture",
                 headers=analyst).json()
    node = next(n for n in arch["nodes"] if n["id"] == AGENT)
    assert node["model"].startswith("LLM-enabled (explicit) · configured untested")
    del plat


# ----------------------------------------------------------- live smoke (optional)
LIVE_PROVIDER = os.environ.get("SECASSESS_LIVE_MODEL_PROVIDER")
LIVE_MODEL = os.environ.get("SECASSESS_LIVE_MODEL_NAME")


@pytest.mark.skipif(not (LIVE_PROVIDER and LIVE_MODEL),
                    reason="set SECASSESS_LIVE_MODEL_PROVIDER and SECASSESS_LIVE_MODEL_NAME")
def test_live_provider_smoke(tmp_path: Path) -> None:
    """Optional: a real local provider (e.g. ollama + mistral) reviews the lab evidence.
    Only local providers are supported here, so no data leaves the machine."""
    assert LIVE_PROVIDER in {"ollama", "openai_compatible"}
    rig = build_review_rig(tmp_path, engagement_kw={
        "allowed_capabilities": frozenset({"inventory.import", "mapping.browser_snapshot",
                                           "evidence.review"}),
        "budget": ExecutionBudget(max_requests=500, max_wall_seconds=36_000,
                                  max_tokens=200_000, max_tasks=50)})
    _assign(rig, _config(rig, provider=LIVE_PROVIDER, model=LIVE_MODEL or "",
                         base_url=os.environ.get("SECASSESS_LIVE_MODEL_URL"),
                         max_output_tokens=1024, timeout_seconds=115))
    out = rig.plat.review_waves.run(engagement_id=E, analyst=rig.analyst, domains=[D.SESSION],
                                    budget=WaveBudget(task_timeout_s=120, max_seconds=300))
    assert _task(out)["status"] == "completed"
    [call] = _calls(rig)
    assert call.status in {"ok", "invalid_output"}, call.error_kind
    for v in rig.plat.findings.list_candidates(rig.pid, E):
        assert v.state in {CandidateState.VERIFIED, CandidateState.REJECTED}
