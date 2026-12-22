"""Action requests, human approvals and signed authorization decisions."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from .common import FrozenModel, Identifier, Principal, Sha256Hex, utcnow
from .engagement import Environment


class RequestOrigin(StrEnum):
    ANALYST = "analyst"  # a human pressed the button
    AGENT_PLAN = "agent_plan"  # an LLM planner proposed it
    SCHEDULER = "scheduler"


class ResourceEstimate(FrozenModel):
    requests: int = Field(default=0, ge=0)
    tokens: int = Field(default=0, ge=0)
    wall_seconds: int = Field(default=0, ge=0)
    tasks: int = Field(default=1, ge=0)


class ActionRequest(FrozenModel):
    request_id: Identifier
    engagement_id: Identifier
    engagement_version: int = Field(ge=1)
    engagement_digest: Sha256Hex
    task_id: Identifier
    capability_id: Identifier
    target: str | None = Field(default=None, max_length=2048)
    environment: Environment
    requested_by: Principal
    origin: RequestOrigin
    # True when the action was proposed from untrusted material (target content, documents,
    # tool output, stored observations). Such requests can never skip human approval.
    derived_from_untrusted: bool = True
    estimate: ResourceEstimate = ResourceEstimate()
    created_at: datetime = Field(default_factory=utcnow)


class ApprovalRecord(FrozenModel):
    approval_id: Identifier
    request_digest: Sha256Hex
    approver_id: Identifier
    approved_at: datetime
    expires_at: datetime
    signature: str = Field(min_length=64, max_length=64)


class DecisionOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


class DenyReason(StrEnum):
    WORKERS_DISABLED = "workers_disabled"
    KILL_SWITCH = "kill_switch"
    ENGAGEMENT_UNKNOWN = "engagement_unknown"
    ENGAGEMENT_NOT_ACTIVE = "engagement_not_active"
    ENGAGEMENT_DIGEST_MISMATCH = "engagement_digest_mismatch"
    OUTSIDE_WINDOW = "outside_window"
    ENVIRONMENT_MISMATCH = "environment_mismatch"
    CAPABILITY_UNKNOWN = "capability_unknown"
    CAPABILITY_NOT_ENABLED = "capability_not_enabled"
    CAPABILITY_NOT_IN_ENGAGEMENT = "capability_not_in_engagement"
    CAPABILITY_ENVIRONMENT = "capability_environment"
    ACTIVE_VALIDATION_DISABLED = "active_validation_disabled"
    TARGET_REQUIRED = "target_required"
    TARGET_UNEXPECTED = "target_unexpected"
    TARGET_INVALID = "target_invalid"
    TARGET_OUT_OF_SCOPE = "target_out_of_scope"
    TARGET_EXCLUDED = "target_excluded"
    NETWORK_BOUNDARY = "network_boundary"
    PRINCIPAL_NOT_PERMITTED = "principal_not_permitted"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_INVALID = "approval_invalid"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"
    INTERNAL_ERROR = "internal_error"


class AuthorizationDecision(FrozenModel):
    decision_id: Identifier
    request_id: Identifier
    request_digest: Sha256Hex
    engagement_digest: Sha256Hex
    outcome: DecisionOutcome
    reasons: tuple[DenyReason, ...] = ()
    approval_ids: tuple[Identifier, ...] = ()
    policy_version: str
    decided_at: datetime
    expires_at: datetime
    signature: str = Field(min_length=64, max_length=64)

    @property
    def allowed(self) -> bool:
        return self.outcome is DecisionOutcome.ALLOW and not self.reasons
