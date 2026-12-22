"""Approved engagement: the immutable authorization envelope for all work.

An ApprovedEngagement is frozen. Any change (scope, capabilities, budgets, window)
is a *new version* that must be approved again; the policy service pins the
approved digest and denies anything whose engagement digest does not match.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from .common import FrozenModel, Identifier, utcnow

# Hard ceilings: budgets are always finite and bounded, whatever an engagement says.
MAX_REQUESTS_CEILING = 100_000
MAX_WALL_SECONDS_CEILING = 7 * 24 * 3600
MAX_TOKENS_CEILING = 50_000_000
MAX_TASKS_CEILING = 10_000


class Environment(StrEnum):
    PRODUCTION = "production"  # real, client-authorized targets: no active validation
    ISOLATED_LAB = "isolated_lab"  # explicitly isolated local lab: validation may be allowed


class TargetKind(StrEnum):
    WEB_ORIGIN = "web_origin"  # scheme://host[:port] with optional path prefix
    API_BASE = "api_base"
    AI_ENDPOINT = "ai_endpoint"


class ScopeTarget(FrozenModel):
    kind: TargetKind
    scheme: str = Field(pattern=r"^https?$")
    host: str = Field(min_length=1, max_length=253, pattern=r"^[a-z0-9.-]+$")
    port: int | None = Field(default=None, ge=1, le=65535)
    path_prefix: str = Field(default="/", pattern=r"^/[^\s?#]*$")
    include_subdomains: bool = False

    @property
    def effective_port(self) -> int:
        return self.port if self.port is not None else (443 if self.scheme == "https" else 80)


class EngagementScope(FrozenModel):
    include: tuple[ScopeTarget, ...] = Field(min_length=1)
    exclude: tuple[ScopeTarget, ...] = ()
    # Only relevant to ISOLATED_LAB engagements: lab hosts that may be private addresses.
    lab_hosts: frozenset[str] = frozenset()


class ExecutionBudget(FrozenModel):
    max_requests: int = Field(gt=0, le=MAX_REQUESTS_CEILING)
    max_wall_seconds: int = Field(gt=0, le=MAX_WALL_SECONDS_CEILING)
    max_tokens: int = Field(gt=0, le=MAX_TOKENS_CEILING)
    max_tasks: int = Field(gt=0, le=MAX_TASKS_CEILING)


class DataHandling(FrozenModel):
    external_processing_allowed: bool = False
    allowed_model_providers: frozenset[str] = frozenset()
    trace_export_allowed: bool = False  # e.g. LangSmith; always redacted when allowed

    @model_validator(mode="after")
    def _providers_need_external(self) -> Self:
        if self.allowed_model_providers and not self.external_processing_allowed:
            raise ValueError("model providers listed but external processing is not allowed")
        return self


class ApprovedEngagement(FrozenModel):
    id: Identifier
    version: int = Field(ge=1)
    project_id: Identifier
    name: str = Field(min_length=1, max_length=200)
    authorization_reference: str = Field(
        min_length=1, max_length=500, description="Signed SoW / rules-of-engagement reference"
    )
    environment: Environment
    scope: EngagementScope
    allowed_capabilities: frozenset[Identifier] = Field(min_length=1)
    # Capabilities that need a per-action human approval in addition to capability defaults.
    extra_approval_capabilities: frozenset[Identifier] = frozenset()
    budget: ExecutionBudget
    data_handling: DataHandling = DataHandling()
    window_start: datetime
    window_end: datetime
    approved_by: Identifier
    approved_at: datetime = Field(default_factory=utcnow)

    @model_validator(mode="after")
    def _validate(self) -> Self:
        if self.window_end <= self.window_start:
            raise ValueError("window_end must be after window_start")
        if self.scope.lab_hosts and self.environment is not Environment.ISOLATED_LAB:
            raise ValueError("lab_hosts are only permitted in isolated_lab engagements")
        return self


class EngagementStatus(StrEnum):
    APPROVED = "approved"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
