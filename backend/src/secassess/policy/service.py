"""Central policy service: the only component that can authorize an action.

Default-deny: every check must pass; any exception becomes DENY(internal_error).
Decisions are signed by the policy identity and bound to the exact request digest,
so an executor can verify a decision without trusting the caller that carries it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from secassess import POLICY_VERSION
from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import (
    ActionRequest,
    ApprovalRecord,
    AuthorizationDecision,
    DecisionOutcome,
    DenyReason,
)
from secassess.contracts.capability import CapabilityCategory, NetworkAccess, RiskLevel
from secassess.contracts.common import (
    Principal,
    PrincipalKind,
    Role,
    canonical_json,
    new_id,
    utcnow,
)
from secassess.contracts.engagement import EngagementStatus, Environment
from secassess.security.keys import SigningKey

from .approvals import ApprovalService
from .budgets import BudgetLedger, CancellationRegistry
from .registries import CapabilityRegistry, EngagementRegistry
from .scope import TargetError, check_network_boundary, check_scope, parse_target

POLICY_PRINCIPAL = Principal(id="svc.policy", kind=PrincipalKind.SYSTEM)
ZERO_DIGEST = "0" * 64


@dataclass(frozen=True)
class PolicyConfig:
    # Phase 1 ships with workers disabled: every decision is DENY(workers_disabled).
    workers_enabled: bool = False
    active_validation_enabled: bool = False
    decision_ttl: timedelta = timedelta(minutes=5)


def decision_payload(d: AuthorizationDecision) -> bytes:
    data = d.model_dump(mode="json", exclude={"signature"})
    return canonical_json(data)


class PolicyService:
    def __init__(
        self,
        *,
        config: PolicyConfig,
        key: SigningKey,
        engagements: EngagementRegistry,
        capabilities: CapabilityRegistry,
        approvals: ApprovalService,
        budgets: BudgetLedger,
        cancellation: CancellationRegistry,
        audit: AuditSink,
    ) -> None:
        self._config = config
        self._key = key
        self._engagements = engagements
        self._capabilities = capabilities
        self._approvals = approvals
        self._budgets = budgets
        self._cancellation = cancellation
        self._audit = audit

    @property
    def config(self) -> PolicyConfig:
        return self._config

    # ------------------------------------------------------------------ decide
    def decide(
        self,
        request: ActionRequest,
        approvals: Sequence[ApprovalRecord] = (),
        now: datetime | None = None,
    ) -> AuthorizationDecision:
        now = now or utcnow()
        reasons: list[DenyReason]
        approval_ids: list[str]
        try:
            reasons, approval_ids = self._evaluate(request, approvals, now)
        except Exception:  # default-deny on any evaluation fault
            reasons, approval_ids = [DenyReason.INTERNAL_ERROR], []
        if not reasons:
            outcome = DecisionOutcome.ALLOW
        elif set(reasons) == {DenyReason.APPROVAL_REQUIRED}:
            outcome = DecisionOutcome.NEEDS_APPROVAL
        else:
            outcome = DecisionOutcome.DENY
        decision = self._sign(request, outcome, reasons, approval_ids, now)
        project_id = None
        try:
            rec = self._engagements.get(request.engagement_id)
            project_id = rec.engagement.project_id if rec is not None else None
        except Exception:  # auditing must not depend on the registry being healthy
            project_id = None
        self._audit.append(
            actor=POLICY_PRINCIPAL,
            action=AuditAction.POLICY_DECISION,
            outcome=outcome.value,
            project_id=project_id,
            engagement_id=request.engagement_id,
            subject_id=decision.decision_id,
            details={
                "request_id": request.request_id,
                "request_digest": decision.request_digest,
                "capability": request.capability_id,
                "requested_by": request.requested_by.id,
                "requester_kind": request.requested_by.kind.value,
                "origin": request.origin.value,
                "reasons": [r.value for r in reasons],
                "policy_version": POLICY_VERSION,
            },
        )
        return decision

    def _evaluate(
        self, req: ActionRequest, approvals: Sequence[ApprovalRecord], now: datetime
    ) -> tuple[list[DenyReason], list[str]]:
        reasons: list[DenyReason] = []
        if self._cancellation.killed:
            return [DenyReason.KILL_SWITCH], []
        if not self._config.workers_enabled:
            reasons.append(DenyReason.WORKERS_DISABLED)

        rec = self._engagements.get(req.engagement_id)
        if rec is None:
            return [*reasons, DenyReason.ENGAGEMENT_UNKNOWN], []
        eng = rec.engagement
        if rec.status is not EngagementStatus.APPROVED:
            reasons.append(DenyReason.ENGAGEMENT_NOT_ACTIVE)
        if (
            req.engagement_digest != rec.pinned_digest
            or req.engagement_version != eng.version
            or eng.digest() != rec.pinned_digest
        ):
            reasons.append(DenyReason.ENGAGEMENT_DIGEST_MISMATCH)
        if not (eng.window_start <= now < eng.window_end):
            reasons.append(DenyReason.OUTSIDE_WINDOW)
        if req.environment is not eng.environment:
            reasons.append(DenyReason.ENVIRONMENT_MISMATCH)
        if self._cancellation.is_cancelled(req.engagement_id, req.task_id):
            reasons.append(DenyReason.CANCELLED)

        cap = self._capabilities.get(req.capability_id)
        if cap is None:
            return [*reasons, DenyReason.CAPABILITY_UNKNOWN], []
        if not self._capabilities.is_enabled(cap.id):
            reasons.append(DenyReason.CAPABILITY_NOT_ENABLED)
        if cap.id not in eng.allowed_capabilities:
            reasons.append(DenyReason.CAPABILITY_NOT_IN_ENGAGEMENT)
        if eng.environment not in cap.allowed_environments:
            reasons.append(DenyReason.CAPABILITY_ENVIRONMENT)
        if cap.category is CapabilityCategory.ACTIVE_VALIDATION:
            if not self._config.active_validation_enabled:
                reasons.append(DenyReason.ACTIVE_VALIDATION_DISABLED)
            if eng.environment is not Environment.ISOLATED_LAB:
                reasons.append(DenyReason.CAPABILITY_ENVIRONMENT)

        # Requester authority: must be an analyst; agents can never request active validation.
        requester = req.requested_by
        if not requester.has_role(Role.ANALYST):
            reasons.append(DenyReason.PRINCIPAL_NOT_PERMITTED)
        if (
            cap.category is CapabilityCategory.ACTIVE_VALIDATION
            and requester.kind is not PrincipalKind.HUMAN
        ):
            reasons.append(DenyReason.PRINCIPAL_NOT_PERMITTED)

        # Target, scope and network boundary.
        if cap.requires_target:
            if not req.target:
                reasons.append(DenyReason.TARGET_REQUIRED)
            else:
                try:
                    t = parse_target(req.target)
                except TargetError as exc:
                    reasons.append(exc.reason)
                else:
                    if (r := check_scope(eng.scope, t)) is not None:
                        reasons.append(r)
                    if cap.network is not NetworkAccess.NONE and (
                        r := check_network_boundary(t, eng.environment, eng.scope.lab_hosts)
                    ) is not None:
                        reasons.append(r)
        elif req.target:
            reasons.append(DenyReason.TARGET_UNEXPECTED)

        # Budgets are finite; a request that would overrun them is denied up front.
        if not self._budgets.can_afford((eng.id, eng.version), req.estimate, eng.budget):
            reasons.append(DenyReason.BUDGET_EXHAUSTED)

        # Human approval requirements. Untrusted provenance and agent requesters can never
        # bypass approval for anything that touches the network or carries elevated risk.
        needs_approval = (
            cap.requires_human_approval
            or cap.id in eng.extra_approval_capabilities
            or (req.derived_from_untrusted and cap.network is not NetworkAccess.NONE)
            or (requester.kind is not PrincipalKind.HUMAN and cap.risk is not RiskLevel.LOW)
        )
        approval_ids: list[str] = []
        if needs_approval:
            valid = [a for a in approvals if self._approvals.verify(a, req, now)]
            if approvals and not valid:
                reasons.append(DenyReason.APPROVAL_INVALID)
            elif not valid:
                reasons.append(DenyReason.APPROVAL_REQUIRED)
            approval_ids = [a.approval_id for a in valid]
        return reasons, approval_ids

    # ------------------------------------------------------------------ signing
    def _sign(
        self,
        req: ActionRequest,
        outcome: DecisionOutcome,
        reasons: Sequence[DenyReason],
        approval_ids: Sequence[str],
        now: datetime,
    ) -> AuthorizationDecision:
        unsigned = AuthorizationDecision.model_construct(
            decision_id=new_id("dec"),
            request_id=req.request_id,
            request_digest=req.digest(),
            engagement_digest=req.engagement_digest,
            outcome=outcome,
            reasons=tuple(reasons),
            approval_ids=tuple(approval_ids),
            policy_version=POLICY_VERSION,
            decided_at=now,
            expires_at=now + self._config.decision_ttl,
            signature=ZERO_DIGEST,
        )
        return AuthorizationDecision.model_validate(
            {**unsigned.__dict__, "signature": self._key.sign(decision_payload(unsigned))}
        )

    def verify_decision(self, decision: AuthorizationDecision) -> bool:
        return self._key.verify(decision_payload(decision), decision.signature)
