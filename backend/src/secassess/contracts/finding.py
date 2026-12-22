"""Findings: claims backed by evidence, with explicit limits and independent review."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from .common import Confidence, FrozenModel, Identifier, utcnow
from .review import Review, ReviewSubject, ReviewVerdict


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class FindingBody(FrozenModel):
    """The reviewable content. Reviews bind to this digest, so edits invalidate them."""

    project_id: Identifier
    engagement_id: Identifier
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=20_000)
    severity: Severity
    confidence: Confidence
    evidence_ids: tuple[Identifier, ...] = Field(min_length=1)
    limitations: tuple[str, ...] = Field(min_length=1)
    reproduction_notes: str | None = Field(default=None, max_length=20_000)
    author_id: Identifier
    ai_assisted: bool = True


class Finding(FrozenModel):
    id: Identifier
    body: FindingBody
    status: FindingStatus = FindingStatus.DRAFT
    reviews: tuple[Review, ...] = ()
    updated_at: datetime = Field(default_factory=utcnow)

    @model_validator(mode="after")
    def _review_rules(self) -> Self:
        body_digest = self.body.digest()
        for r in self.reviews:
            if r.subject_type is not ReviewSubject.FINDING or r.subject_id != self.id:
                raise ValueError("review does not belong to this finding")
        if self.status is FindingStatus.CONFIRMED:
            independent_accepts = [
                r
                for r in self.reviews
                if r.verdict is ReviewVerdict.ACCEPTED
                and r.reviewer.id != self.body.author_id
                and r.subject_digest == body_digest
            ]
            if not independent_accepts:
                raise ValueError(
                    "a finding is confirmed only by an independent accepted review "
                    "of its current content"
                )
        return self
