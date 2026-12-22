"""Contract invariants: immutability, finiteness, review independence, trust labels."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from secassess.contracts import (
    Capability,
    CapabilityCategory,
    Confidence,
    DataHandling,
    EngagementScope,
    Environment,
    ExecutionBudget,
    Finding,
    FindingBody,
    FindingStatus,
    NetworkAccess,
    Review,
    ReviewSubject,
    ReviewVerdict,
    RiskLevel,
    ScopeTarget,
    Severity,
    TargetKind,
    Task,
    TaskStatus,
    UntrustedContent,
)
from secassess.contracts.task import InvalidTransitionError

from .conftest import AGENT, ANALYST, REVIEWER, make_engagement


def test_engagement_is_frozen_and_strict() -> None:
    eng = make_engagement()
    with pytest.raises(ValidationError):
        eng.name = "x"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        make_engagement(unexpected_field=True)


def test_digest_changes_with_scope() -> None:
    a = make_engagement()
    b = make_engagement(
        scope=EngagementScope(include=(
            ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="https", host="other.example.com"),
        )),
        window_start=a.window_start, window_end=a.window_end, approved_at=a.approved_at,
    )
    assert a.digest() != b.digest()


@pytest.mark.parametrize(
    "budget",
    [
        dict(max_requests=0, max_wall_seconds=1, max_tokens=1, max_tasks=1),
        dict(max_requests=-1, max_wall_seconds=1, max_tokens=1, max_tasks=1),
        dict(max_requests=10**9, max_wall_seconds=1, max_tokens=1, max_tasks=1),
        dict(max_requests=1, max_wall_seconds=10**9, max_tokens=1, max_tasks=1),
        dict(max_requests=1, max_wall_seconds=1, max_tokens=None, max_tasks=1),
    ],
)
def test_budgets_are_finite_and_positive(budget: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ExecutionBudget(**budget)  # type: ignore[arg-type]


def test_engagement_window_and_lab_hosts() -> None:
    eng = make_engagement()
    with pytest.raises(ValidationError):
        make_engagement(window_end=eng.window_start - timedelta(seconds=1),
                        window_start=eng.window_start)
    with pytest.raises(ValidationError):
        make_engagement(scope=EngagementScope(
            include=eng.scope.include, lab_hosts=frozenset({"juice.lab"})))
    with pytest.raises(ValidationError):
        make_engagement(allowed_capabilities=frozenset())


def test_external_processing_default_deny() -> None:
    assert DataHandling().external_processing_allowed is False
    with pytest.raises(ValidationError):
        DataHandling(allowed_model_providers=frozenset({"anthropic"}))


@pytest.mark.parametrize(
    "overrides",
    [
        dict(allowed_environments=frozenset({Environment.PRODUCTION, Environment.ISOLATED_LAB})),
        dict(network=NetworkAccess.IN_SCOPE_HTTP),
        dict(requires_human_approval=False),
    ],
)
def test_active_validation_invariants(overrides: dict[str, object]) -> None:
    base: dict[str, object] = dict(
        id="lab.x", description="d", category=CapabilityCategory.ACTIVE_VALIDATION,
        risk=RiskLevel.HIGH, network=NetworkAccess.LAB_ONLY,
        allowed_environments=frozenset({Environment.ISOLATED_LAB}),
        requires_human_approval=True, requires_target=True,
    )
    Capability(**base)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Capability(**{**base, **overrides})  # type: ignore[arg-type]


def test_task_state_machine() -> None:
    t = Task(id="t1", engagement_id="eng-1", capability_id="c", purpose="p", created_by="h.bob")
    t = t.transition(TaskStatus.AUTHORIZED).transition(TaskStatus.RUNNING)
    done = t.transition(TaskStatus.COMPLETED)
    with pytest.raises(InvalidTransitionError):
        done.transition(TaskStatus.RUNNING)
    with pytest.raises(InvalidTransitionError):
        Task(id="t2", engagement_id="e", capability_id="c", purpose="p",
             created_by="x").transition(TaskStatus.RUNNING)  # must be authorized first


def test_untrusted_content_label_and_hash() -> None:
    c = UntrustedContent.of("hello")
    with pytest.raises(ValidationError):
        UntrustedContent(trust="trusted", media_type="text/plain", text="x",  # type: ignore[arg-type]
                         sha256=c.sha256)
    with pytest.raises(ValidationError):
        UntrustedContent(media_type="text/plain", text="tampered", sha256=c.sha256)


def _body() -> FindingBody:
    return FindingBody(
        project_id="proj-1", engagement_id="eng-1", title="Reflected input",
        description="Parameter q is reflected without encoding.", severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM, evidence_ids=("evd_1",),
        limitations=("Not verified in all browsers.",), author_id=ANALYST.id,
    )


def _review(body: FindingBody, reviewer=REVIEWER, digest=None) -> Review:  # type: ignore[no-untyped-def]
    return Review(id="rv1", subject_type=ReviewSubject.FINDING, subject_id="f1",
                  subject_digest=digest or body.digest(), reviewer=reviewer,
                  verdict=ReviewVerdict.ACCEPTED, rationale="Reproduced from evidence.")


def test_finding_requires_evidence_and_limitations() -> None:
    with pytest.raises(ValidationError):
        FindingBody(**{**_body().model_dump(), "evidence_ids": ()})
    with pytest.raises(ValidationError):
        FindingBody(**{**_body().model_dump(), "limitations": ()})


def test_finding_confirmation_needs_independent_human_review() -> None:
    body = _body()
    with pytest.raises(ValidationError):
        Finding(id="f1", body=body, status=FindingStatus.CONFIRMED)
    ok = Finding(id="f1", body=body, status=FindingStatus.CONFIRMED, reviews=(_review(body),))
    assert ok.status is FindingStatus.CONFIRMED


def test_agent_cannot_review() -> None:
    with pytest.raises(ValidationError):
        _review(_body(), reviewer=AGENT)


def test_self_review_does_not_confirm() -> None:
    body = _body().model_copy(update={"author_id": REVIEWER.id})
    with pytest.raises(ValidationError):
        Finding(id="f1", body=body, status=FindingStatus.CONFIRMED, reviews=(_review(body),))


def test_edit_after_review_invalidates_confirmation() -> None:
    body = _body()
    review = _review(body)
    edited = body.model_copy(update={"severity": Severity.CRITICAL})
    with pytest.raises(ValidationError):
        Finding(id="f1", body=edited, status=FindingStatus.CONFIRMED, reviews=(review,))
