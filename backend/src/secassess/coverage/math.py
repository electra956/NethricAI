"""Coverage arithmetic. Every ratio is reported with its numerator and denominator.

Definitions (per feature, per objective area, or overall):

* ``total``        — mapped (feature, test case) pairs
* ``in_scope``     — total - not_applicable
* ``conclusive``   — passed + failed
* ``coverage``     — conclusive / in_scope        (None when in_scope == 0)
* ``pass_rate``    — passed / conclusive          (None when conclusive == 0)
* ``open``         — in_scope - conclusive        (everything still unknown)

Inconclusive, blocked, planned, pending, in-progress and not-assessed pairs are *open*:
they never count towards coverage or pass rate.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from secassess.contracts.mapping import CoverageState

# Feature rollup precedence: the first state present wins (PASSED only if all passed).
ROLLUP_ORDER = (
    CoverageState.FAILED,
    CoverageState.BLOCKED,
    CoverageState.IN_PROGRESS,
    CoverageState.PENDING_APPROVAL,
    CoverageState.INCONCLUSIVE,
    CoverageState.PLANNED,
    CoverageState.NOT_ASSESSED,
)


@dataclass(frozen=True)
class Ratio:
    numerator: int
    denominator: int

    @property
    def value(self) -> float | None:
        return None if self.denominator == 0 else round(self.numerator / self.denominator, 4)

    def as_dict(self) -> dict[str, int | float | None]:
        return {"numerator": self.numerator, "denominator": self.denominator,
                "value": self.value}


@dataclass(frozen=True)
class CoverageSummary:
    total: int
    by_state: dict[str, int]
    in_scope: int
    conclusive: int
    open: int
    coverage: Ratio
    pass_rate: Ratio

    def as_dict(self) -> dict[str, object]:
        return {
            "total": self.total, "by_state": self.by_state, "in_scope": self.in_scope,
            "conclusive": self.conclusive, "open": self.open,
            "coverage": self.coverage.as_dict(), "pass_rate": self.pass_rate.as_dict(),
            "definitions": {
                "coverage": "(passed + failed) / (total - not_applicable)",
                "pass_rate": "passed / (passed + failed)",
            },
        }


def summarize(states: Iterable[CoverageState]) -> CoverageSummary:
    counts = Counter(states)
    total = sum(counts.values())
    passed, failed = counts[CoverageState.PASSED], counts[CoverageState.FAILED]
    in_scope = total - counts[CoverageState.NOT_APPLICABLE]
    conclusive = passed + failed
    by_state = {s.value: counts[s] for s in CoverageState}
    assert sum(by_state.values()) == total  # every pair is in exactly one state
    return CoverageSummary(
        total=total, by_state=by_state, in_scope=in_scope, conclusive=conclusive,
        open=in_scope - conclusive, coverage=Ratio(conclusive, in_scope),
        pass_rate=Ratio(passed, conclusive),
    )


def rollup(states: Iterable[CoverageState]) -> CoverageState:
    present = set(states)
    if not present:
        return CoverageState.NOT_ASSESSED
    if present == {CoverageState.NOT_APPLICABLE}:
        return CoverageState.NOT_APPLICABLE
    present.discard(CoverageState.NOT_APPLICABLE)
    if present == {CoverageState.PASSED}:
        return CoverageState.PASSED
    for s in ROLLUP_ORDER:
        if s in present:
            return s
    return CoverageState.NOT_ASSESSED  # passed mixed with nothing else is handled above
