"""Independent human review of evidence or findings."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from .common import FrozenModel, Identifier, Principal, Role, Sha256Hex, utcnow


class ReviewSubject(StrEnum):
    EVIDENCE = "evidence"
    FINDING = "finding"


class ReviewVerdict(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"


class Review(FrozenModel):
    id: Identifier
    subject_type: ReviewSubject
    subject_id: Identifier
    subject_digest: Sha256Hex  # digest of the exact content that was reviewed
    reviewer: Principal
    verdict: ReviewVerdict
    rationale: str = Field(min_length=1, max_length=4000)
    reviewed_at: datetime = Field(default_factory=utcnow)

    @model_validator(mode="after")
    def _human_reviewer(self) -> Self:
        if not self.reviewer.has_role(Role.REVIEWER):
            raise ValueError("reviews must be made by a human principal with the reviewer role")
        return self
