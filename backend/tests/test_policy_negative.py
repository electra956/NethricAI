"""Negative authorization tests: nothing is allowed without every check passing."""

from __future__ import annotations

from datetime import timedelta

import pytest

from secassess.contracts import (
    ApprovalRecord,
    DecisionOutcome,
    DenyReason,
    EngagementStatus,
    Environment,
    RequestOrigin,
    ResourceEstimate,
    Role,
)
from secassess.contracts.common import utcnow
from secassess.policy import ApprovalError
from secassess.wiring import Core

from .conftest import ADMIN, AGENT, ANALYST, APPROVER, REVIEWER, RequestFactory, make_engagement


def reasons(core: Core, req, approvals=(), now=None) -> set[DenyReason]:  # type: ignore[no-untyped-def]
    d = core.policy.decide(req, approvals, now=now)
    assert core.policy.verify_decision(d)
    if d.reasons:
        assert not d.allowed
    return set(d.reasons)


# --- Phase 1 shipped configuration -------------------------------------------------

def test_phase1_denies_everything_even_a_perfect_request(
    phase1_core: Core, make_request: RequestFactory
) -> None:
    for cap in ("inventory.import", "mapping.http_fetch", "mapping.browser_snapshot"):
        target = None if cap == "inventory.import" else "https://app.example.com/"
        d = phase1_core.policy.decide(make_request(phase1_core, capability_id=cap, target=target))
        assert d.outcome is DecisionOutcome.DENY
        assert DenyReason.WORKERS_DISABLED in d.reasons
        assert DenyReason.CAPABILITY_NOT_ENABLED in d.reasons
        assert not d.allowed


def test_baseline_allow_exists_so_negatives_are_meaningful(
    core: Core, make_request: RequestFactory
) -> None:
    d = core.policy.decide(make_request(core))
    assert d.outcome is DecisionOutcome.ALLOW and d.allowed


# --- Engagement --------------------------------------------------------------------

def test_unknown_engagement(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.ENGAGEMENT_UNKNOWN in reasons(
        core, make_request(core, engagement_id="eng-nope")
    )


def test_tampered_engagement_digest_or_version(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.ENGAGEMENT_DIGEST_MISMATCH in reasons(
        core, make_request(core, engagement_digest="b" * 64)
    )
    assert DenyReason.ENGAGEMENT_DIGEST_MISMATCH in reasons(
        core, make_request(core, engagement_version=2)
    )


@pytest.mark.parametrize("status", [EngagementStatus.SUSPENDED, EngagementStatus.REVOKED])
def test_inactive_engagement(core: Core, make_request: RequestFactory, status) -> None:  # type: ignore[no-untyped-def]
    core.engagements.set_status("eng-1", status, APPROVER)
    assert DenyReason.ENGAGEMENT_NOT_ACTIVE in reasons(core, make_request(core))


def test_outside_window(core: Core, make_request: RequestFactory) -> None:
    later = utcnow() + timedelta(days=30)
    assert DenyReason.OUTSIDE_WINDOW in reasons(core, make_request(core), now=later)


def test_environment_mismatch(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.ENVIRONMENT_MISMATCH in reasons(
        core, make_request(core, environment=Environment.ISOLATED_LAB)
    )


def test_engagement_versions_are_immutable(core: Core) -> None:
    from secassess.policy import RegistryError

    with pytest.raises(RegistryError):
        core.engagements.register(make_engagement(name="changed"), APPROVER)


@pytest.mark.parametrize("who", [ANALYST, AGENT, ADMIN])
def test_only_human_engagement_approvers_register(core: Core, who) -> None:  # type: ignore[no-untyped-def]
    from secassess.policy import RegistryError

    with pytest.raises(RegistryError):
        core.engagements.register(make_engagement(version=2, approved_by=who.id), who)


# --- Capability --------------------------------------------------------------------

def test_unknown_capability(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.CAPABILITY_UNKNOWN in reasons(
        core, make_request(core, capability_id="shell.exec", target=None)
    )


def test_capability_not_enabled(core: Core, make_request: RequestFactory) -> None:
    r = reasons(core, make_request(core, capability_id="report.docx", target=None))
    assert {DenyReason.CAPABILITY_NOT_ENABLED, DenyReason.CAPABILITY_NOT_IN_ENGAGEMENT} <= r


def test_only_admin_enables_capabilities(core: Core) -> None:
    from secassess.policy import RegistryError

    for who in (ANALYST, AGENT, APPROVER):
        with pytest.raises(RegistryError):
            core.capabilities.enable("report.docx", who)


# --- Requester / target ------------------------------------------------------------

def test_requester_without_analyst_role(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.PRINCIPAL_NOT_PERMITTED in reasons(
        core, make_request(core, requested_by=REVIEWER)
    )


def test_target_required_and_unexpected(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.TARGET_REQUIRED in reasons(core, make_request(core, target=None))
    assert DenyReason.TARGET_UNEXPECTED in reasons(
        core, make_request(core, capability_id="inventory.import", target="https://x.example/")
    )


def test_out_of_scope_and_excluded(core: Core, make_request: RequestFactory) -> None:
    assert DenyReason.TARGET_OUT_OF_SCOPE in reasons(
        core, make_request(core, target="https://evil.example.net/")
    )
    assert DenyReason.TARGET_EXCLUDED in reasons(
        core, make_request(core, target="https://app.example.com/admin/users")
    )


# --- Stop rules --------------------------------------------------------------------

def test_kill_switch(core: Core, make_request: RequestFactory) -> None:
    core.cancellation.kill_all()
    assert reasons(core, make_request(core)) == {DenyReason.KILL_SWITCH}


def test_cancelled_engagement_and_task(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core)
    core.cancellation.cancel_task(req.task_id)
    assert DenyReason.CANCELLED in reasons(core, req)
    core.cancellation.cancel_engagement("eng-1")
    assert DenyReason.CANCELLED in reasons(core, make_request(core))


def test_budget_would_overrun(core: Core, make_request: RequestFactory) -> None:
    big = ResourceEstimate(requests=11, tokens=0, wall_seconds=0, tasks=1)
    assert DenyReason.BUDGET_EXHAUSTED in reasons(core, make_request(core, estimate=big))


def test_evaluation_fault_is_deny(core: Core, make_request: RequestFactory, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def boom(*_a, **_k):  # type: ignore[no-untyped-def]
        raise RuntimeError("registry down")

    req = make_request(core)
    before = len(core.audit.events())
    monkeypatch.setattr(core.engagements, "get", boom)
    d = core.policy.decide(req)
    assert d.outcome is DecisionOutcome.DENY and d.reasons == (DenyReason.INTERNAL_ERROR,)
    assert core.audit.events()[before].outcome == "deny"  # still audited


# --- Approvals: LLM / untrusted content cannot self-authorize ----------------------

def test_capability_requiring_approval(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core, capability_id="mapping.browser_snapshot")
    d = core.policy.decide(req)
    assert d.outcome is DecisionOutcome.NEEDS_APPROVAL and not d.allowed
    ok = core.policy.decide(req, [core.approvals.approve(req, APPROVER)])
    assert ok.allowed


def test_untrusted_derived_network_action_needs_approval(
    core: Core, make_request: RequestFactory
) -> None:
    req = make_request(core, derived_from_untrusted=True)
    assert reasons(core, req) == {DenyReason.APPROVAL_REQUIRED}


def test_agent_requester_needs_human_approval(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core, requested_by=AGENT, origin=RequestOrigin.AGENT_PLAN)
    assert reasons(core, req) == {DenyReason.APPROVAL_REQUIRED}


def test_agent_cannot_approve_even_with_roles(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core, derived_from_untrusted=True)
    with pytest.raises(ApprovalError):
        core.approvals.approve(req, AGENT)


def test_no_self_approval(core: Core, make_request: RequestFactory) -> None:
    dual_role = APPROVER.model_copy(update={"roles": APPROVER.roles | {Role.ANALYST}})
    req = make_request(core, requested_by=dual_role, derived_from_untrusted=True)
    with pytest.raises(ApprovalError):
        core.approvals.approve(req, req.requested_by)


def test_forged_approval_rejected(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core, derived_from_untrusted=True)
    forged = ApprovalRecord(
        approval_id="apr_forged", request_digest=req.digest(), approver_id=APPROVER.id,
        approved_at=utcnow(), expires_at=utcnow() + timedelta(minutes=5), signature="f" * 64,
    )
    assert reasons(core, req, [forged]) == {DenyReason.APPROVAL_INVALID}


def test_approval_for_other_request_rejected(core: Core, make_request: RequestFactory) -> None:
    req_a = make_request(core, derived_from_untrusted=True)
    req_b = make_request(core, derived_from_untrusted=True, target="https://app.example.com/x")
    approval_a = core.approvals.approve(req_a, APPROVER)
    assert reasons(core, req_b, [approval_a]) == {DenyReason.APPROVAL_INVALID}


def test_expired_approval_rejected(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core, derived_from_untrusted=True)
    a = core.approvals.approve(req, APPROVER, ttl=timedelta(minutes=1))
    later = utcnow() + timedelta(minutes=2)
    assert DenyReason.APPROVAL_INVALID in reasons(core, req, [a], now=later)


def test_approval_cannot_override_scope(core: Core, make_request: RequestFactory) -> None:
    req = make_request(core, derived_from_untrusted=True, target="https://evil.example.net/")
    a = core.approvals.approve(req, APPROVER)
    d = core.policy.decide(req, [a])
    assert d.outcome is DecisionOutcome.DENY and DenyReason.TARGET_OUT_OF_SCOPE in d.reasons


def test_every_decision_is_audited(core: Core, make_request: RequestFactory) -> None:
    before = len(core.audit.events())
    for _ in range(3):
        core.policy.decide(make_request(core, target="https://evil.example.net/"))
    decisions = [e for e in core.audit.events()[before:] if e.action.value == "policy.decision"]
    assert len(decisions) == 3 and all(e.outcome == "deny" for e in decisions)
