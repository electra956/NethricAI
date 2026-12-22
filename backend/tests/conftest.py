from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest

from secassess.contracts import (
    ActionRequest,
    ApprovedEngagement,
    EngagementScope,
    Environment,
    ExecutionBudget,
    Principal,
    PrincipalKind,
    RequestOrigin,
    ResourceEstimate,
    Role,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.common import new_id, utcnow
from secassess.policy.service import PolicyConfig
from secassess.wiring import Core, build_core

APPROVER = Principal(
    id="h.alice", kind=PrincipalKind.HUMAN,
    roles=frozenset({Role.ENGAGEMENT_APPROVER, Role.ACTION_APPROVER}),
)
ANALYST = Principal(id="h.bob", kind=PrincipalKind.HUMAN, roles=frozenset({Role.ANALYST}))
REVIEWER = Principal(id="h.carol", kind=PrincipalKind.HUMAN, roles=frozenset({Role.REVIEWER}))
ADMIN = Principal(id="h.dave", kind=PrincipalKind.HUMAN, roles=frozenset({Role.ADMIN}))
# An agent that was (wrongly) assigned approver roles: has_role must still refuse them.
AGENT = Principal(
    id="agent.planner", kind=PrincipalKind.AGENT,
    roles=frozenset({Role.ANALYST, Role.ACTION_APPROVER, Role.REVIEWER, Role.ENGAGEMENT_APPROVER}),
)


def make_engagement(**overrides: Any) -> ApprovedEngagement:
    now = utcnow()
    base: dict[str, Any] = dict(
        id="eng-1",
        version=1,
        project_id="proj-1",
        name="Acme web assessment",
        authorization_reference="SOW-2026-001 signed",
        environment=Environment.PRODUCTION,
        scope=EngagementScope(
            include=(
                ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="https", host="app.example.com"),
                ScopeTarget(
                    kind=TargetKind.API_BASE, scheme="https", host="api.example.com",
                    path_prefix="/v1",
                ),
            ),
            exclude=(
                ScopeTarget(
                    kind=TargetKind.WEB_ORIGIN, scheme="https", host="app.example.com",
                    path_prefix="/admin",
                ),
            ),
        ),
        allowed_capabilities=frozenset(
            {"inventory.import", "mapping.http_fetch", "mapping.browser_snapshot"}
        ),
        budget=ExecutionBudget(max_requests=10, max_wall_seconds=600, max_tokens=1000, max_tasks=5),
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=7),
        approved_by=APPROVER.id,
    )
    base.update(overrides)
    return ApprovedEngagement(**base)


def _core(workers_enabled: bool, enable: tuple[str, ...]) -> Core:
    core = build_core(PolicyConfig(workers_enabled=workers_enabled))
    core.engagements.register(make_engagement(), APPROVER)
    for cap in enable:
        core.capabilities.enable(cap, ADMIN)
    return core


@pytest.fixture
def phase1_core() -> Core:
    """The shipped Phase 1 configuration: workers disabled, nothing enabled."""
    return _core(False, ())


@pytest.fixture
def core() -> Core:
    """Policy logic under test: workers flag on so individual rules can be isolated."""
    return _core(True, ("inventory.import", "mapping.http_fetch", "mapping.browser_snapshot"))


RequestFactory = Callable[..., ActionRequest]


@pytest.fixture
def make_request() -> RequestFactory:
    def factory(core: Core, **overrides: Any) -> ActionRequest:
        rec = core.engagements.get(overrides.pop("engagement_id", "eng-1"))
        eng_id = rec.engagement.id if rec else "eng-unknown"
        base: dict[str, Any] = dict(
            request_id=new_id("req"),
            engagement_id=eng_id,
            engagement_version=rec.engagement.version if rec else 1,
            engagement_digest=rec.pinned_digest if rec else "a" * 64,
            task_id=new_id("task"),
            capability_id="mapping.http_fetch",
            target="https://app.example.com/login",
            environment=Environment.PRODUCTION,
            requested_by=ANALYST,
            origin=RequestOrigin.ANALYST,
            derived_from_untrusted=False,
            estimate=ResourceEstimate(requests=1, tokens=0, wall_seconds=5, tasks=1),
        )
        base.update(overrides)
        return ActionRequest(**base)

    return factory
