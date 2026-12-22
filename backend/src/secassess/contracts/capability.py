"""Capability: a named, reviewed unit of tool access. Tools only exist as capabilities."""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from .common import FrozenModel, Identifier
from .engagement import Environment


class CapabilityCategory(StrEnum):
    INVENTORY = "inventory"  # approved asset inventory, no target interaction beyond scope
    ANALYST_MAPPING = "analyst_mapping"  # analyst-directed browsing/mapping of in-scope targets
    EVIDENCE_REVIEW = "evidence_review"  # offline review of stored evidence
    REPORTING = "reporting"  # offline report generation
    ACTIVE_VALIDATION = "active_validation"  # only ever in ISOLATED_LAB


class NetworkAccess(StrEnum):
    NONE = "none"
    IN_SCOPE_HTTP = "in_scope_http"  # HTTP(S) only to scope-matched targets
    LAB_ONLY = "lab_only"  # only to lab hosts of an isolated_lab engagement


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Capability(FrozenModel):
    id: Identifier
    description: str = Field(min_length=1)
    category: CapabilityCategory
    risk: RiskLevel
    network: NetworkAccess
    allowed_environments: frozenset[Environment] = Field(min_length=1)
    requires_human_approval: bool
    requires_target: bool
    # Unrestricted shell / arbitrary network tools are not representable: no such flag exists.

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        if self.category is CapabilityCategory.ACTIVE_VALIDATION:
            if self.allowed_environments != frozenset({Environment.ISOLATED_LAB}):
                raise ValueError("active_validation capabilities are isolated_lab only")
            if self.network is not NetworkAccess.LAB_ONLY:
                raise ValueError("active_validation capabilities must be LAB_ONLY")
            if not self.requires_human_approval:
                raise ValueError("active_validation capabilities require human approval")
        if self.network is NetworkAccess.LAB_ONLY and Environment.PRODUCTION in (
            self.allowed_environments
        ):
            raise ValueError("LAB_ONLY network access cannot be allowed in production")
        if self.network is not NetworkAccess.NONE and not self.requires_target:
            raise ValueError("network capabilities must declare a target")
        return self
