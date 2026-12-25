"""Validated model output and settings schemas (Phase 11.1).

Model output is untrusted. It is accepted only when it parses as JSON and validates against
one of these schemas; ``extra="forbid"`` (inherited from ``FrozenModel``) rejects anything
else, such as an attempted action, approval, scope change or tool call. There is no field
through which a model could authorize, confirm a finding or change scope.
"""

from __future__ import annotations

from typing import Any

from pydantic import Field, field_validator

from secassess.contracts.common import Confidence, FrozenModel
from secassess.contracts.finding import Severity

_ID = Field(min_length=1, max_length=200)


class ModelCandidate(FrozenModel):
    """One proposed claim. It must point at a stored observation and state the exact
    attribute value it relies on, so the independent verifier can check it."""

    title: str = Field(min_length=5, max_length=300)
    claim: str = Field(min_length=10, max_length=2000)
    feature_id: str = _ID
    test_case_id: str = _ID
    observation_id: str = _ID
    evidence_id: str = _ID
    attribute: str = Field(min_length=1, max_length=64)  # same bounds as Assertion
    equals: str | int | bool | None
    severity: Severity
    severity_justification: str = Field(min_length=10, max_length=1000)
    confidence: Confidence
    uncertainty: str = Field(min_length=3, max_length=1000)


class ModelReviewOutput(FrozenModel):
    """Structured evidence analysis returned by a model-assisted specialist."""

    observation_summary: str = Field(min_length=1, max_length=1500)
    evidence_refs: tuple[str, ...] = Field(default=(), max_length=50)
    candidates: tuple[ModelCandidate, ...] = Field(default=(), max_length=10)
    confidence: Confidence
    missing_information: tuple[str, ...] = Field(default=(), max_length=20)
    recommended_objectives: tuple[str, ...] = Field(default=(), max_length=20)
    limitations: tuple[str, ...] = Field(min_length=1, max_length=10)

    @field_validator("missing_information", "limitations", "recommended_objectives")
    @classmethod
    def _bounded_items(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if any(len(x) > 500 for x in v):
            raise ValueError("list items must be at most 500 characters")
        return v


class ModelSettings(FrozenModel):
    """Per-configuration limits stored in ``model_configs.settings_json``."""

    max_output_tokens: int = Field(default=1024, ge=64, le=8192)
    timeout_seconds: float = Field(default=60.0, ge=1.0, le=300.0)
    # Total tokens (prompt + completion) this configuration may use in its project;
    # None = no per-configuration cap (the engagement token budget still applies).
    token_budget: int | None = Field(default=None, ge=1, le=100_000_000)

    @classmethod
    def from_json(cls, raw: dict[str, Any] | None) -> ModelSettings:
        data = {k: v for k, v in (raw or {}).items() if k in cls.model_fields}
        try:
            return cls.model_validate(data)
        except ValueError:
            return cls()


def schema_hint(model: type[FrozenModel]) -> str:
    """A compact JSON shape description placed in the trusted system prompt."""
    if model is ModelReviewOutput:
        return (
            '{"observation_summary": str, "evidence_refs": [str], '
            '"candidates": [{"title": str, "claim": str, "feature_id": str, '
            '"test_case_id": str, "observation_id": str, "evidence_id": str, '
            '"attribute": str, "equals": str|integer|bool|null, '
            '"severity": "info"|"low"|"medium"|"high"|"critical", '
            '"severity_justification": str, "confidence": "low"|"medium"|"high", '
            '"uncertainty": str}], "confidence": "low"|"medium"|"high", '
            '"missing_information": [str], "recommended_objectives": [str], '
            '"limitations": [str]}'
        )
    return "{}"
