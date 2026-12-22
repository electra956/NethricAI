"""Execution gate: the single choke point between a decision and any tool handler.

Handlers are never called directly. The gate re-verifies everything it can without
trusting its caller: decision signature, request binding, expiry, single use,
kill switch, cancellation, engagement status and budget.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import ActionRequest, AuthorizationDecision
from secassess.contracts.capability import CapabilityCategory
from secassess.contracts.common import Principal, PrincipalKind, Role, utcnow
from secassess.contracts.engagement import EngagementStatus
from secassess.contracts.observation import UntrustedContent
from secassess.contracts.task import TaskStatus
from secassess.policy.budgets import BudgetExceededError, BudgetLedger, CancellationRegistry
from secassess.policy.registries import CapabilityRegistry, EngagementRegistry, RegistryError
from secassess.policy.service import PolicyService

GATE_PRINCIPAL = Principal(id="svc.execution_gate", kind=PrincipalKind.SYSTEM)


@dataclass(frozen=True)
class ExecutionContext:
    request: ActionRequest
    decision: AuthorizationDecision
    _cancelled: Callable[[], bool]

    def should_stop(self) -> bool:
        """Handlers must poll this between units of work and stop promptly."""
        return self._cancelled()


Handler = Callable[[ExecutionContext], UntrustedContent]


@dataclass(frozen=True)
class ExecutionResult:
    status: TaskStatus
    reason: str
    output: UntrustedContent | None = None


class ExecutionGate:
    def __init__(
        self,
        *,
        policy: PolicyService,
        engagements: EngagementRegistry,
        capabilities: CapabilityRegistry,
        budgets: BudgetLedger,
        cancellation: CancellationRegistry,
        audit: AuditSink,
    ) -> None:
        self._policy = policy
        self._engagements = engagements
        self._capabilities = capabilities
        self._budgets = budgets
        self._cancellation = cancellation
        self._audit = audit
        self._handlers: dict[str, Handler] = {}
        self._used: set[str] = set()
        self._lock = threading.Lock()

    def register_handler(self, capability_id: str, handler: Handler, actor: Principal) -> None:
        if not actor.has_role(Role.ADMIN):
            raise RegistryError("only an admin can register handlers")
        cap = self._capabilities.get(capability_id)
        if cap is None:
            raise RegistryError("handlers can only be registered for catalogued capabilities")
        if (
            cap.category is CapabilityCategory.ACTIVE_VALIDATION
            and not self._policy.config.active_validation_enabled
        ):
            raise RegistryError("active validation handlers are disabled in this deployment")
        self._handlers[capability_id] = handler

    def _refuse(self, req: ActionRequest, status: TaskStatus, why: str) -> ExecutionResult:
        self._audit.append(
            actor=GATE_PRINCIPAL,
            action=AuditAction.EXECUTION_REFUSED,
            outcome=why,
            engagement_id=req.engagement_id,
            subject_id=req.task_id,
            details={"request_id": req.request_id, "capability": req.capability_id},
        )
        return ExecutionResult(status, why)

    def execute(
        self, request: ActionRequest, decision: AuthorizationDecision, now: datetime | None = None
    ) -> ExecutionResult:
        now = now or utcnow()
        if not self._policy.verify_decision(decision):
            return self._refuse(request, TaskStatus.DENIED, "decision signature invalid")
        if decision.request_digest != request.digest() or decision.request_id != (
            request.request_id
        ):
            return self._refuse(request, TaskStatus.DENIED, "decision not bound to this request")
        if not decision.allowed:
            return self._refuse(request, TaskStatus.DENIED, "decision is not an allow")
        if now >= decision.expires_at:
            return self._refuse(request, TaskStatus.DENIED, "decision expired")
        with self._lock:
            if decision.decision_id in self._used:
                return self._refuse(request, TaskStatus.DENIED, "decision already used")
            self._used.add(decision.decision_id)
        if self._cancellation.killed:
            return self._refuse(request, TaskStatus.CANCELLED, "kill switch engaged")
        if self._cancellation.is_cancelled(request.engagement_id, request.task_id):
            return self._refuse(request, TaskStatus.CANCELLED, "cancelled")
        rec = self._engagements.get(request.engagement_id)
        if (
            rec is None
            or rec.status is not EngagementStatus.APPROVED
            or rec.pinned_digest != decision.engagement_digest
        ):
            return self._refuse(request, TaskStatus.DENIED, "engagement no longer valid")
        handler = self._handlers.get(request.capability_id)
        if handler is None:
            return self._refuse(request, TaskStatus.BLOCKED, "no handler registered")
        try:
            self._budgets.consume(
                (rec.engagement.id, rec.engagement.version), request.estimate, rec.engagement.budget
            )
        except BudgetExceededError:
            return self._refuse(request, TaskStatus.BUDGET_EXHAUSTED, "budget exhausted")

        self._audit.append(
            actor=GATE_PRINCIPAL,
            action=AuditAction.EXECUTION_STARTED,
            outcome="started",
            project_id=rec.engagement.project_id,
            engagement_id=request.engagement_id,
            subject_id=request.task_id,
            details={"decision_id": decision.decision_id, "capability": request.capability_id},
        )
        ctx = ExecutionContext(
            request,
            decision,
            lambda: self._cancellation.killed
            or self._cancellation.is_cancelled(request.engagement_id, request.task_id),
        )
        try:
            output = handler(ctx)
        except Exception as exc:  # tool faults are recorded, never retried silently
            result = ExecutionResult(TaskStatus.FAILED, f"handler error: {type(exc).__name__}")
        else:
            if ctx.should_stop():
                result = ExecutionResult(TaskStatus.CANCELLED, "cancelled during execution")
            else:
                result = ExecutionResult(TaskStatus.COMPLETED, "completed", output)
        self._audit.append(
            actor=GATE_PRINCIPAL,
            action=AuditAction.EXECUTION_FINISHED,
            outcome=result.status.value,
            project_id=rec.engagement.project_id,
            engagement_id=request.engagement_id,
            subject_id=request.task_id,
            details={"decision_id": decision.decision_id, "reason": result.reason},
        )
        return result
