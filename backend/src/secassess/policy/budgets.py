"""Finite execution budgets and cancellation (stop rules)."""

from __future__ import annotations

import threading
from dataclasses import dataclass

from secassess.contracts.authorization import ResourceEstimate
from secassess.contracts.engagement import ExecutionBudget


@dataclass
class Usage:
    requests: int = 0
    tokens: int = 0
    wall_seconds: int = 0
    tasks: int = 0


class BudgetExceededError(RuntimeError):
    pass


class BudgetLedger:
    """Per-engagement-version usage. Checks and consumption are atomic."""

    def __init__(self) -> None:
        self._usage: dict[tuple[str, int], Usage] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _fits(u: Usage, e: ResourceEstimate, b: ExecutionBudget) -> bool:
        return (
            u.requests + e.requests <= b.max_requests
            and u.tokens + e.tokens <= b.max_tokens
            and u.wall_seconds + e.wall_seconds <= b.max_wall_seconds
            and u.tasks + e.tasks <= b.max_tasks
        )

    def can_afford(self, key: tuple[str, int], e: ResourceEstimate, b: ExecutionBudget) -> bool:
        with self._lock:
            return self._fits(self._usage.get(key, Usage()), e, b)

    def consume(self, key: tuple[str, int], e: ResourceEstimate, b: ExecutionBudget) -> Usage:
        with self._lock:
            u = self._usage.setdefault(key, Usage())
            if not self._fits(u, e, b):
                raise BudgetExceededError(f"budget exhausted for {key[0]} v{key[1]}")
            u.requests += e.requests
            u.tokens += e.tokens
            u.wall_seconds += e.wall_seconds
            u.tasks += e.tasks
            return Usage(u.requests, u.tokens, u.wall_seconds, u.tasks)

    def usage(self, key: tuple[str, int]) -> Usage:
        with self._lock:
            u = self._usage.get(key, Usage())
            return Usage(u.requests, u.tokens, u.wall_seconds, u.tasks)


class CancellationRegistry:
    """Global kill switch plus engagement- and task-level cancellation. One-way."""

    def __init__(self) -> None:
        self._kill = threading.Event()
        self._engagements: set[str] = set()
        self._tasks: set[str] = set()
        self._lock = threading.Lock()

    def kill_all(self) -> None:
        self._kill.set()

    @property
    def killed(self) -> bool:
        return self._kill.is_set()

    def cancel_engagement(self, engagement_id: str) -> None:
        with self._lock:
            self._engagements.add(engagement_id)

    def cancel_task(self, task_id: str) -> None:
        with self._lock:
            self._tasks.add(task_id)

    def is_cancelled(self, engagement_id: str, task_id: str) -> bool:
        with self._lock:
            return engagement_id in self._engagements or task_id in self._tasks
