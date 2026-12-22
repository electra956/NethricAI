"""Phase 3: Recon Agent modules, imports, scope labelling, cancellation and tampering."""

from __future__ import annotations

import json
from typing import Any

import pytest

from secassess.audit.log import verify_chain
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.engagement import EngagementStatus
from secassess.contracts.recon import ObservationOrigin, ReconModule, ScopeStatus
from secassess.recon import agent as agent_mod
from secassess.recon.agent import ImportStatus
from secassess.recon.parsers import ImportFormat, ImportParseError, parse_import
from secassess.recon.sanitize import sanitize_response_headers, sanitize_url

from .conftest import ADMIN, AGENT, ANALYST, APPROVER, make_engagement
from .phase3_support import build_lab_rig, lab_engagement

ALL = list(ReconModule)
P = "proj-1"


def _rig(**kw: Any) -> Any:
    return build_lab_rig(make_engagement(), **kw)


def _import(rig: Any, content: str, fmt: ImportFormat = ImportFormat.RECORDS_JSON,
            origin: ObservationOrigin = ObservationOrigin.INVENTORY_EXPORT,
            label: str = "client-asset-register", modules: Any = ALL,
            who: Principal = ANALYST, engagement_id: str = "eng-1") -> Any:
    return rig.agent.run_import(
        engagement_id=engagement_id, requested_by=who, origin=origin, source_label=label,
        fmt=fmt, modules=modules, content=content.encode(),
    )


RECORDS = json.dumps({"records": [
    {"type": "domain", "name": "app.example.com"},
    {"type": "domain", "name": "forgotten.example.com"},
    {"type": "domain", "name": "10.0.0.5"},
    {"type": "service", "host": "api.example.com", "port": 443, "service": "https"},
    {"type": "service", "host": "app.example.com", "port": 22, "service": "ssh"},
    {"type": "http", "url": "https://app.example.com/login?next=/home&token=abc123",
     "status": 200, "title": "Sign in",
     "headers": {"Server": "nginx/1.25", "X-Powered-By": "Express",
                 "Set-Cookie": "sid=s3cr3t-cookie-value; HttpOnly; Path=/",
                 "Authorization": "Bearer abcdefghijklmnop",
                 "Content-Type": "text/html"}},
    {"type": "http", "url": "https://app.example.com/api/v1/search", "status": 429,
     "resource_type": "xhr",
     "headers": {"Retry-After": "30", "cf-ray": "8a1b", "Server": "cloudflare"}},
    {"type": "endpoint", "url": "https://app.example.com/admin/users"},
    {"type": "endpoint", "url": "https://user:pw@app.example.com/x"},
    {"type": "script", "url": "https://app.example.com/static/main.js",
     "content": "fetch('/api/v1/items'); const x = \"https://evil.example/collect\";"
                " const y = '/images/logo.png'; const t = `/api/v1/u/${id}`;"},
]})


def test_sanitizers_drop_secrets_and_values() -> None:
    s = sanitize_url("https://u:p@App.Example.com:8443/a/b?token=xyz&q=1#frag")
    assert s is not None
    assert s.url == "https://app.example.com:8443/a/b?token=&q="
    assert s.had_userinfo and s.query_names == ("token", "q")
    h = sanitize_response_headers({
        "Set-Cookie": "sid=VALUE123; Secure; HttpOnly; SameSite=Lax",
        "Authorization": "Bearer abc", "X-Custom": "secret-stuff", "Server": "nginx",
    })
    assert h["set-cookie"] == "sid; Secure; HttpOnly; SameSite=Lax"
    assert "VALUE123" not in json.dumps(h) and "secret-stuff" not in json.dumps(h)
    assert h["authorization"] == "[REDACTED]" and h["x-custom"] == "[omitted]"


def test_import_classifies_scope_and_never_authorizes() -> None:
    rig = _rig()
    result = _import(rig, RECORDS)
    assert result.status is ImportStatus.COMPLETED, result.reasons
    obs = {o.subject: o for o in rig.store.list(P)}
    assert obs["app.example.com"].scope_status is ScopeStatus.IN_SCOPE
    assert obs["forgotten.example.com"].scope_status is ScopeStatus.OUT_OF_SCOPE
    assert obs["10.0.0.5"].scope_status is ScopeStatus.BOUNDARY_DENIED
    assert obs["api.example.com:443/tcp"].scope_status is ScopeStatus.OUT_OF_SCOPE  # path /v1
    assert obs["app.example.com:22/tcp"].scope_status is ScopeStatus.INDETERMINATE
    assert obs["GET https://app.example.com/admin/users"].scope_status is ScopeStatus.EXCLUDED
    invalid = [o for o in obs.values() if o.scope_reason == "credentials_in_url"]
    assert invalid and all(o.scope_status is ScopeStatus.INVALID for o in invalid)
    # Every observation is untrusted, evidence-backed, limited and never an authorization.
    for o in obs.values():
        assert o.authorized_target is False and o.trust == "untrusted"
        assert o.evidence_refs == (result.evidence_id,)
        assert o.limitations and o.provenance.decision_id == result.decision_id
    # Discovered out-of-scope assets cannot be used as targets: policy still denies.
    rec = rig.core.engagements.get("eng-1")
    assert rec is not None
    assert all(t.host != "forgotten.example.com" for t in rec.engagement.scope.include)


def test_modules_extract_expected_observations_and_strip_secrets() -> None:
    rig = _rig()
    _import(rig, RECORDS)
    obs = rig.store.list(P)
    kinds = {(o.module, o.kind) for o in obs}
    assert (ReconModule.TECHNOLOGY_HEADERS, "technology") in kinds
    assert (ReconModule.TECHNOLOGY_HEADERS, "security_header") in kinds
    assert (ReconModule.TECHNOLOGY_HEADERS, "cookie_attributes") in kinds
    assert (ReconModule.PROTECTIVE_CONTROLS, "rate_limit") in kinds
    assert (ReconModule.PROTECTIVE_CONTROLS, "edge_protection") in kinds
    js = {o.subject: o for o in obs if o.module is ReconModule.JS_API_REFERENCES}
    assert "https://app.example.com/api/v1/items" in js
    assert js["https://evil.example/collect"].scope_status is ScopeStatus.OUT_OF_SCOPE
    assert not any("logo.png" in s or "${" in s for s in js)  # non-API + template excluded
    dumped = json.dumps([o.model_dump(mode="json") for o in obs])
    for secret in ("s3cr3t-cookie-value", "abc123", "abcdefghijklmnop", "user:pw"):
        assert secret not in dumped
    cookie = next(o for o in obs if o.kind == "cookie_attributes")
    assert cookie.attributes["secure"] is False and cookie.attributes["httponly"] is True


def test_stable_ids_and_merge_on_reimport() -> None:
    rig = _rig()
    first = _import(rig, RECORDS)
    second = _import(rig, RECORDS)
    assert set(first.observation_ids) == set(second.observation_ids)
    o = rig.store.get(P, first.observation_ids[0])
    assert o is not None and o.sightings == 2
    assert set(o.evidence_refs) == {first.evidence_id, second.evidence_id}


@pytest.mark.parametrize("fmt,content,expect", [
    (ImportFormat.LINES, "# ct log\napp.example.com\n*.example.com\nhttps://app.example.com/a\n",
     {"app.example.com", "example.com"}),
    (ImportFormat.SERVICES_CSV, "host,port,protocol,service\napp.example.com,443,tcp,https\n",
     {"app.example.com:443/tcp"}),
])
def test_other_formats(fmt: ImportFormat, content: str, expect: set[str]) -> None:
    rig = _rig()
    r = _import(rig, content, fmt=fmt, origin=ObservationOrigin.PASSIVE_SOURCE,
                label="ct_log_export")
    assert r.status is ImportStatus.COMPLETED
    assert expect <= {o.subject for o in rig.store.list(P)}


def test_har_import_ignores_request_secrets() -> None:
    har = {"log": {"entries": [{
        "request": {"method": "GET", "url": "https://app.example.com/home",
                    "headers": [{"name": "Cookie", "value": "sid=HARSECRET"}],
                    "postData": {"text": "password=hunter2"}},
        "response": {"status": 200, "headers": [{"name": "Server", "value": "nginx"}],
                     "content": {"mimeType": "text/html"}},
    }]}}
    rig = _rig()
    r = _import(rig, json.dumps(har), fmt=ImportFormat.HAR)
    assert r.status is ImportStatus.COMPLETED
    dumped = json.dumps([o.model_dump(mode="json") for o in rig.store.list(P)])
    assert "HARSECRET" not in dumped and "hunter2" not in dumped


def test_module_selection_is_respected() -> None:
    rig = _rig()
    _import(rig, RECORDS, modules=[ReconModule.DOMAIN_INVENTORY])
    assert {o.module for o in rig.store.list(P)} == {ReconModule.DOMAIN_INVENTORY}


def test_rejections_fail_safe_and_are_audited() -> None:
    rig = _rig()
    cases = [
        dict(origin=ObservationOrigin.PASSIVE_SOURCE, label="random-scraper"),
        dict(origin=ObservationOrigin.LAB_FIXTURE, label="fixture"),  # production engagement
        dict(origin=ObservationOrigin.BROWSER_WORKSPACE, label="x"),
        dict(modules=[]),
        dict(who=AGENT),  # agents propose; imports are analyst-led
    ]
    for kw in cases:
        r = _import(rig, RECORDS, **kw)  # type: ignore[arg-type]
        assert r.status is ImportStatus.REJECTED, kw
    assert rig.store.list(P) == []
    rejected = [e for e in rig.core.audit.events()
                if e.action is AuditAction.RECON_IMPORT and e.outcome == "rejected"]
    assert len(rejected) == len(cases)


def test_malformed_import_rejects_whole_batch() -> None:
    rig = _rig()
    bad = json.dumps({"records": [{"type": "domain", "name": "ok.example.com"},
                                  {"type": "form", "form": {"page_url": "https://a", "action": "",
                                   "method": "post", "fields": [{"name": "p", "type": "password",
                                                                 "value": "leak"}]}}]})
    r = _import(rig, bad)
    assert r.status is ImportStatus.FAILED and "failed validation" in r.reasons[0]
    assert rig.store.list(P) == []
    with pytest.raises(ImportParseError):
        parse_import(ImportFormat.HAR, b"not json")


def test_policy_denials_unauthorized_and_disabled() -> None:
    # Shipped default: workers disabled -> denied, nothing stored.
    rig = _rig(workers_enabled=False)
    r = _import(rig, RECORDS)
    assert r.status is ImportStatus.DENIED and "workers_disabled" in r.reasons
    # Capability never enabled by an admin.
    rig = _rig(enable=())
    r = _import(rig, RECORDS)
    assert r.status is ImportStatus.DENIED and "capability_not_enabled" in r.reasons
    # A human without the analyst role.
    outsider = Principal(id="h.eve", kind=PrincipalKind.HUMAN, roles=frozenset({Role.REVIEWER}))
    rig = _rig()
    r = _import(rig, RECORDS, who=outsider)
    assert r.status is ImportStatus.DENIED and "principal_not_permitted" in r.reasons
    # Suspended engagement.
    rig.core.engagements.set_status("eng-1", EngagementStatus.SUSPENDED, APPROVER)
    r = _import(rig, RECORDS)
    assert r.status is ImportStatus.DENIED and "engagement_not_active" in r.reasons
    assert rig.store.list(P) == []


def test_cancellation_before_and_during_import() -> None:
    rig = _rig()
    rig.core.cancellation.cancel_engagement("eng-1")
    r = _import(rig, RECORDS)
    assert r.status is ImportStatus.DENIED and "cancelled" in r.reasons

    rig = _rig()
    original = agent_mod.run_modules

    def cancelling(*a: Any, **kw: Any) -> Any:
        rig.core.cancellation.cancel_engagement("eng-1")  # analyst hits "cancel" mid-run
        return original(*a, **kw)

    agent_mod.run_modules = cancelling  # type: ignore[assignment]
    try:
        r = _import(rig, RECORDS)
    finally:
        agent_mod.run_modules = original  # type: ignore[assignment]
    assert r.status is ImportStatus.CANCELLED
    assert rig.store.list(P) == []  # nothing persisted from a cancelled run


def test_kill_switch_stops_imports() -> None:
    rig = _rig()
    rig.core.cancellation.kill_all()
    r = _import(rig, RECORDS)
    assert r.status is ImportStatus.DENIED and r.reasons == ("kill_switch",)


def test_staged_input_tampering_is_detected() -> None:
    rig = _rig()
    real_decide = rig.core.policy.decide

    def decide_then_tamper(request: Any, *a: Any, **kw: Any) -> Any:
        d = real_decide(request, *a, **kw)
        staged = rig.agent._staged[request.task_id]
        rig.agent._staged[request.task_id] = type(staged)(
            b'{"records":[{"type":"domain","name":"attacker.example"}]}', staged.sha256,
            staged.fmt, staged.modules, staged.origin, staged.source_label, staged.requested_by,
        )
        return d

    rig.core.policy.decide = decide_then_tamper  # type: ignore[method-assign]
    r = _import(rig, RECORDS)
    assert r.status is ImportStatus.FAILED
    assert "StagedInputTamperedError" in r.reasons[0]
    assert rig.store.list(P) == []


def test_observation_and_evidence_tampering_detected() -> None:
    rig = _rig()
    r = _import(rig, RECORDS)
    oid = r.observation_ids[0]
    assert rig.recorder.verify(P, oid).ok  # type: ignore[union-attr]

    # 1) Edit the stored record (scope status flipped to in-scope).
    stored = rig.store.get_stored(P, oid)
    tampered = dict(stored.record, scope_status="in_scope", subject="evil.example")
    rig.store._tamper_for_tests(P, oid, tampered)
    res = rig.recorder.verify(P, oid)
    assert res is not None and not res.ok and "record digest" in " ".join(res.problems)

    # 2) Attacker rewrites record AND stored digest consistently: audit anchor still catches it.
    rig2 = _rig()
    r2 = _import(rig2, RECORDS)
    oid2 = r2.observation_ids[0]
    obs = rig2.store.get(P, oid2)
    forged = obs.model_copy(update={"subject": "forged.example"})
    rig2.store.put(forged)
    res2 = rig2.recorder.verify(P, oid2)
    assert res2 is not None and not res2.ok
    assert any("audit-chain anchor" in p for p in res2.problems)

    # 3) Evidence bytes changed in the blob store.
    rig3 = _rig()
    r3 = _import(rig3, RECORDS)
    ev = rig3.core.evidence.get(P, r3.evidence_id)
    rig3.core.evidence._store._tamper_for_tests(ev.artifact.storage_ref, b"tampered")
    res3 = rig3.recorder.verify(P, r3.observation_ids[0])
    assert res3 is not None and not res3.ok
    assert any("bytes do not match" in p for p in res3.problems)
    assert "byte integrity" in res3.note

    # 4) Audit log itself remains verifiable (and would flag edits).
    assert verify_chain(rig3.core.audit.events(), rig3.core.audit._signer) == []  # type: ignore[attr-defined]


def test_cross_project_reads_are_isolated() -> None:
    rig = _rig()
    r = _import(rig, RECORDS)
    assert rig.store.get("proj-other", r.observation_ids[0]) is None
    assert rig.recorder.verify("proj-other", r.observation_ids[0]) is None
    assert rig.core.evidence.get("proj-other", r.evidence_id) is None


def test_agent_proposals_are_in_scope_only_and_need_approval() -> None:
    rig = _rig()
    _import(rig, RECORDS)
    proposals = rig.agent.propose_followups(rig.store.list(P))
    assert proposals, "expected at least one in-scope follow-up proposal"
    for req in proposals:
        assert req.requested_by.kind is PrincipalKind.AGENT and req.derived_from_untrusted
        assert "evil.example" not in (req.target or "") and "/admin" not in (req.target or "")
        d = rig.core.policy.decide(req)
        assert not d.allowed and "approval_required" in {x.value for x in d.reasons}


def test_lab_fixture_origin_allowed_only_in_lab() -> None:
    rig = build_lab_rig(lab_engagement(8080))
    r = _import(rig, "127.0.0.1\nportal.acme-demo.test\n", fmt=ImportFormat.LINES,
                origin=ObservationOrigin.LAB_FIXTURE, label="demo_fixture",
                engagement_id="eng-lab")
    assert r.status is ImportStatus.COMPLETED
    by = {o.subject: o for o in rig.store.list("proj-lab")}
    assert by["127.0.0.1"].scope_status is ScopeStatus.IN_SCOPE  # declared lab host
    assert by["portal.acme-demo.test"].scope_status is ScopeStatus.BOUNDARY_DENIED
    _ = ADMIN
