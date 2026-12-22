"""Task and its explicit failure-aware state machine."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from .common import FrozenModel, Identifier, utcnow


class TaskStatus(StrEnum):
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    COMPLETED = "completed"
    # Terminal failure states: each is distinct so the cause is never ambiguous.
    DENIED = "denied"  # policy denied
    CANCELLED = "cancelled"  # operator / kill switch
    BUDGET_EXHAUSTED = "budget_exhausted"
    TIMED_OUT = "timed_out"
    FAILED = "failed"  # tool / runtime error
    BLOCKED = "blocked"  # stop rule tripped; needs human attention


TERMINAL_STATES = frozenset(
    {
        TaskStatus.COMPLETED,
        TaskStatus.DENIED,
        TaskStatus.CANCELLED,
        TaskStatus.BUDGET_EXHAUSTED,
        TaskStatus.TIMED_OUT,
        TaskStatus.FAILED,
        TaskStatus.BLOCKED,
    }
)

_ALWAYS = {TaskStatus.CANCELLED, TaskStatus.DENIED, TaskStatus.BLOCKED}
ALLOWED_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.PLANNED: frozenset({TaskStatus.AWAITING_APPROVAL, TaskStatus.AUTHORIZED} | _ALWAYS),
    TaskStatus.AWAITING_APPROVAL: frozenset({TaskStatus.AUTHORIZED} | _ALWAYS),
    TaskStatus.AUTHORIZED: frozenset({TaskStatus.RUNNING, TaskStatus.TIMED_OUT} | _ALWAYS),
    TaskStatus.RUNNING: frozenset(
        {
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
            TaskStatus.BUDGET_EXHAUSTED,
            TaskStatus.TIMED_OUT,
        }
        | _ALWAYS
    ),
    **{s: frozenset() for s in TERMINAL_STATES},
}


class InvalidTransitionError(ValueError):
    pass


class Task(FrozenModel):
    id: Identifier
    engagement_id: Identifier
    capability_id: Identifier
    target: str | None = None
    purpose: str = Field(min_length=1, max_length=2000)
    status: TaskStatus = TaskStatus.PLANNED
    parent_task_id: Identifier | None = None
    created_by: Identifier
    created_at: datetime = Field(default_factory=utcnow)
    status_reason: str | None = None

    def transition(self, new: TaskStatus, reason: str | None = None) -> Task:
        if new not in ALLOWED_TRANSITIONS[self.status]:
            raise InvalidTransitionError(f"{self.status} -> {new} is not allowed")
        return self.model_copy(update={"status": new, "status_reason": reason})
