"""Strict Pydantic v2 request and response schemas for the Phase 2 API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from secassess.contracts.common import Role
from secassess.contracts.engagement import (
    MAX_REQUESTS_CEILING,
    MAX_TASKS_CEILING,
    MAX_TOKENS_CEILING,
    MAX_WALL_SECONDS_CEILING,
    EngagementStatus,
    Environment,
    TargetKind,
)
from secassess.contracts.project import DataClassification
from secassess.models.types import ProviderKind


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ------------------------------------------------------------------------ Auth
class RegisterRequest(ApiModel):
    email: str = Field(min_length=3, max_length=255)
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=200)  # Phase 9: same as admin-created

    @field_validator("email")
    @classmethod
    def _email_shape(cls, value: str) -> str:
        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("valid email address required")
        return value.lower()


class LoginRequest(ApiModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=200)


class UserResponse(BaseModel):
    id: str
    email: str
    display_name: str
    roles: list[str]
    created_at: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    user: UserResponse


# -------------------------------------------------------------------- Projects
class CreateProjectRequest(ApiModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=1000)
    classification: DataClassification = DataClassification.CLIENT_RESTRICTED
    external_processing_allowed: bool = False


class UpdateProjectRequest(ApiModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    classification: DataClassification | None = None
    external_processing_allowed: bool | None = None


class AddProjectMemberRequest(ApiModel):
    email: str = Field(min_length=3, max_length=255)
    roles: list[Role] = Field(min_length=1)


class ProjectResponse(BaseModel):
    id: str
    name: str
    description: str
    owner_id: str
    classification: str
    namespace: str
    external_processing_allowed: bool
    engagement_count: int = 0
    model_count: int = 0
    created_at: str
    updated_at: str


# ------------------------------------------------------- Assessments / Wizard
TaskCategoryChoice = Literal[
    "inventory",
    "analyst_mapping",
    "evidence_review",
    "reporting",
]


def _default_task_categories() -> list[TaskCategoryChoice]:
    return ["inventory", "analyst_mapping", "evidence_review"]


class BudgetInput(ApiModel):
    max_requests: int = Field(default=200, gt=0, le=MAX_REQUESTS_CEILING)
    max_wall_seconds: int = Field(default=3600, gt=0, le=MAX_WALL_SECONDS_CEILING)
    max_tokens: int = Field(default=200_000, gt=0, le=MAX_TOKENS_CEILING)
    max_tasks: int = Field(default=50, gt=0, le=MAX_TASKS_CEILING)


class CreateAssessmentRequest(ApiModel):
    name: str = Field(min_length=1, max_length=200)
    target_url: str = Field(min_length=1, max_length=2048)
    target_kind: TargetKind = TargetKind.WEB_ORIGIN
    include_subdomains: bool = False
    authorization_reference: str = Field(min_length=3, max_length=500)
    environment: Environment = Environment.PRODUCTION
    approved_assets: list[str] = Field(default_factory=list, max_length=100)
    exclusions: list[str] = Field(default_factory=list, max_length=100)
    lab_hosts: list[str] = Field(default_factory=list, max_length=50)
    task_categories: list[TaskCategoryChoice] = Field(
        default_factory=_default_task_categories,
        min_length=1,
    )
    budget: BudgetInput = Field(default_factory=BudgetInput)
    external_processing_allowed: bool = False
    allowed_model_providers: list[str] = Field(default_factory=list)
    trace_export_allowed: bool = False
    window_start: datetime | None = None
    window_end: datetime | None = None


class UpdateEngagementStatusRequest(ApiModel):
    status: EngagementStatus


# ----------------------------------------------------------------- Model Config
class CreateModelConfigRequest(ApiModel):
    provider: ProviderKind
    model_name: str = Field(min_length=1, max_length=200)
    display_name: str = Field(min_length=1, max_length=200)
    base_url: str | None = Field(default=None, max_length=512)
    api_version: str | None = Field(default=None, max_length=64)
    api_key: str | None = Field(default=None, max_length=2048)
    is_default: bool = False
    enabled: bool = True
    # Phase 11.1 limits for agent calls (stored in settings_json).
    max_output_tokens: int | None = Field(default=None, ge=64, le=8192)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=300.0)
    token_budget: int | None = Field(default=None, ge=1, le=100_000_000)


class UpdateModelConfigRequest(ApiModel):
    model_name: str | None = Field(default=None, min_length=1, max_length=200)
    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    base_url: str | None = Field(default=None, max_length=512)
    clear_base_url: bool = False
    api_version: str | None = Field(default=None, max_length=64)
    api_key: str | None = Field(default=None, max_length=2048)
    clear_api_key: bool = False
    is_default: bool | None = None
    enabled: bool | None = None
    # Phase 11.1 limits for agent calls (stored in settings_json).
    max_output_tokens: int | None = Field(default=None, ge=64, le=8192)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=300.0)
    token_budget: int | None = Field(default=None, ge=1, le=100_000_000)
    clear_token_budget: bool = False


class ModelConfigResponse(BaseModel):
    """Never includes raw API keys — exposes only secret_configured and masked_hint."""

    id: str
    project_id: str
    provider: str
    model_name: str
    display_name: str
    base_url: str | None
    api_version: str | None
    external: bool
    secret_configured: bool
    secret_masked_hint: str | None
    is_default: bool
    enabled: bool
    last_tested_at: str | None
    last_test_status: str | None
    last_test_latency_ms: int | None
    last_test_error: str | None
    last_test_preview: str | None
    max_output_tokens: int = 1024
    timeout_seconds: float = 60.0
    token_budget: int | None = None
    tokens_used: int = 0
    created_at: str
    updated_at: str


# ------------------------------------------------------------------ Registries
class CreateRegistryEntryRequest(ApiModel):
    entry_id: str = Field(
        min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
    )
    version: str = Field(min_length=1, max_length=64, pattern=r"^[0-9A-Za-z._-]+$")
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=1000)
    content_text: str = Field(min_length=1, max_length=50_000)
    referenced_capabilities: list[str] = Field(default_factory=list)
    system_prompts: list[str] = Field(default_factory=list)
    skills: list[str] = Field(default_factory=list)
