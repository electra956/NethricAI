"""Audit chain integrity, independent audit identity, evidence provenance and integrity."""

from __future__ import annotations

import pytest

from secassess.audit import InMemoryAuditLog, verify_chain
from secassess.contracts import AuditAction, Confidence, Provenance, SourceKind, SourceRef
from secassess.contracts.evidence import INTEGRITY_SCOPE_NOTE
from secassess.evidence.integrity import ProjectIsolationError
from secassess.security.keys import SigningKey
from secassess.wiring import Core, Keys

from .conftest import ANALYST, RequestFactory


def test_chain_verifies_and_detects_tampering() -> None:
    key = SigningKey.generate("svc.audit")
    log = InMemoryAuditLog(key)
    for i in range(3):
        log.append(actor=ANALYST, action=AuditAction.CANCELLATION, outcome=f"o{i}")
    events = list(log.events())
    assert verify_chain(events, key) == []

    edited = events.copy()
    edited[1] = edited[1].model_copy(update={"outcome": "rewritten"})
    assert any("hash mismatch" in p for p in verify_chain(edited, key))

    dropped = [events[0], events[2]]
    assert verify_chain(dropped, key)

    assert verify_chain(events, SigningKey.generate("svc.audit"))  # wrong key


def test_audit_details_are_redacted() -> None:
    key = SigningKey.generate("svc.audit")
    log = InMemoryAuditLog(key)
    e = log.append(actor=ANALYST, action=AuditAction.CANCELLATION, outcome="x",
                   details={"cookie": "sid=abc", "note": "Authorization: Bearer abcdefghijkl"})
    assert e.details["cookie"] == "[REDACTED]"
    assert "abcdefghijkl" not in str(e.details)


def test_service_identities_are_distinct() -> None:
    k = SigningKey.generate("svc.policy")
    with pytest.raises(ValueError):
        Keys(policy=k, approval=SigningKey.generate("svc.approval"), audit=k)


def test_core_audit_trail_verifies(core: Core, make_request: RequestFactory) -> None:
    core.policy.decide(make_request(core))
    core.policy.decide(make_request(core, target="https://evil.example.net/"))
    assert verify_chain(core.audit.events(), core.audit._signer) == []
    assert {e.audit_identity for e in core.audit.events()} == {"svc.audit"}


def _prov(decision_id: str, task_id: str) -> Provenance:
    return Provenance(
        collected_by=ANALYST.id, capability_id="mapping.http_fetch", decision_id=decision_id,
        task_id=task_id, tool_name="http_fetch", tool_version="0.0-test",
        sources=(SourceRef(kind=SourceKind.HTTP_EXCHANGE, uri="https://app.example.com/login"),),
    )


def test_evidence_requires_allow_decision_and_verifies(
    core: Core, make_request: RequestFactory
) -> None:
    req = make_request(core)
    d = core.policy.decide(req)
    ev = core.evidence.record(
        engagement_id="eng-1", decision=d, data=b"HTTP/1.1 200 OK\r\n\r\nhello",
        media_type="message/http", provenance=_prov(d.decision_id, req.task_id),
        summary="Login page response", confidence=Confidence.HIGH,
        limitations=("Single response; not representative of all states.",),
    )
    assert ev.integrity_note == INTEGRITY_SCOPE_NOTE
    result = core.evidence.verify(ev)
    assert result.matches and "not establish" in result.note

    core.evidence._store._tamper_for_tests(ev.artifact.storage_ref, b"changed")
    assert core.evidence.verify(ev).matches is False


def test_evidence_refused_under_deny_or_mismatched_decision(
    core: Core, make_request: RequestFactory
) -> None:
    req = make_request(core, target="https://evil.example.net/")
    deny = core.policy.decide(req)
    with pytest.raises(PermissionError):
        core.evidence.record(
            engagement_id="eng-1", decision=deny, data=b"x", media_type="text/plain",
            provenance=_prov(deny.decision_id, req.task_id), summary="s",
            confidence=Confidence.LOW, limitations=("l",),
        )
    ok_req = make_request(core)
    allow = core.policy.decide(ok_req)
    with pytest.raises(PermissionError):
        core.evidence.record(
            engagement_id="eng-1", decision=allow, data=b"x", media_type="text/plain",
            provenance=_prov("dec_other", ok_req.task_id), summary="s",
            confidence=Confidence.LOW, limitations=("l",),
        )


def test_blob_store_project_isolation(core: Core) -> None:
    store = core.evidence._store
    key = store.put("proj-1", b"client data")
    with pytest.raises(ProjectIsolationError):
        store.get("proj-2", key)
