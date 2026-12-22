"""Recon observations and browser-workspace capture contracts.

A recon observation records that something was *seen*. It is never an authorization:
``authorized_target`` is a fixed ``False`` literal, and nothing converts an observation
into a ``ScopeTarget``. Only a new, human-approved engagement version can widen scope.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field

from .common import Confidence, FrozenModel, Identifier, Sha256Hex, canonical_json, sha256_hex
from .observation import SourceKind

AttrValue = str | int | bool | None | tuple[str, ...]


class ReconModule(StrEnum):
    """Selectable inventory modules. None of them sends traffic on its own."""

    DOMAIN_INVENTORY = "domain_inventory"
    SERVICE_INVENTORY = "service_inventory"
    HTTP_METADATA = "http_metadata"
    TECHNOLOGY_HEADERS = "technology_headers"  # technology + security-header observations
    CONTENT_ENDPOINTS = "content_endpoints"
    JS_API_REFERENCES = "js_api_references"
    PROTECTIVE_CONTROLS = "protective_controls"  # observed WAF / rate-limit indicators


class ObservationOrigin(StrEnum):
    PASSIVE_SOURCE = "passive_source"  # export from an approved passive source
    ANALYST_OBSERVATION = "analyst_observation"
    INVENTORY_EXPORT = "inventory_export"  # client / tool inventory export
    LAB_FIXTURE = "lab_fixture"  # isolated_lab engagements only
    BROWSER_WORKSPACE = "browser_workspace"  # analyst-led browser session capture


class ScopeStatus(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    EXCLUDED = "excluded"
    BOUNDARY_DENIED = "boundary_denied"  # private / loopback / metadata / non-lab host
    INVALID = "invalid"  # ambiguous or unparseable: never normalised
    INDETERMINATE = "indeterminate"  # e.g. non-HTTP service on an in-scope host


class ObservationProvenance(FrozenModel):
    capability_id: Identifier
    decision_id: Identifier
    task_id: Identifier
    collected_by: Identifier
    tool_name: str = Field(min_length=1, max_length=200)
    tool_version: str = Field(min_length=1, max_length=100)
    source_kind: SourceKind
    source_label: str = Field(min_length=1, max_length=200)
    source_digest: Sha256Hex  # SHA-256 of the raw imported / captured bytes


class ReconObservation(FrozenModel):
    id: Identifier
    project_id: Identifier
    engagement_id: Identifier
    module: ReconModule
    kind: str = Field(min_length=1, max_length=64)
    origin: ObservationOrigin
    subject: str = Field(min_length=1, max_length=2048)
    attributes: dict[str, AttrValue] = Field(default_factory=dict)
    scope_status: ScopeStatus
    scope_reason: str | None = Field(default=None, max_length=200)
    authorized_target: Literal[False] = False
    confidence: Confidence
    evidence_refs: tuple[Identifier, ...] = Field(min_length=1)
    limitations: tuple[str, ...] = Field(min_length=1)
    provenance: ObservationProvenance
    first_seen_at: datetime
    last_seen_at: datetime
    sightings: int = Field(default=1, ge=1)
    trust: Literal["untrusted"] = "untrusted"


def stable_observation_id(
    project_id: str, engagement_id: str, module: ReconModule, kind: str, subject: str
) -> str:
    """Deterministic id: the same thing seen twice in one engagement has one id."""
    key = canonical_json([project_id, engagement_id, module.value, kind, subject])
    return f"obs_{sha256_hex(key)[:40]}"


# --------------------------------------------------------------------- browser workspace
class SessionStatus(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"  # workspace TTL / approval expiry reached
    REVOKED = "revoked"  # logout or analyst close
    CANCELLED = "cancelled"  # kill switch / engagement or task cancellation


class AuthState(StrEnum):
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"  # analyst attested a completed login (+MFA)
    EXPIRED = "expired"  # the application ended the session


class FormField(FrozenModel):
    """Form schema only. There is deliberately no ``value`` field."""

    name: str = Field(max_length=200)
    type: str = Field(max_length=40)
    required: bool = False
    autocomplete: str | None = Field(default=None, max_length=60)


class FormSchema(FrozenModel):
    page_url: str = Field(max_length=2048)
    action: str = Field(max_length=2048)
    method: str = Field(max_length=10)
    fields: tuple[FormField, ...] = ()


class RequestMetadata(FrozenModel):
    method: str = Field(max_length=10)
    url: str = Field(max_length=2048)  # sanitized: no userinfo, fragment or query values
    resource_type: str = Field(max_length=40)
    status: int | None = None
    outcome: Literal["permitted", "blocked"]
    block_reason: str | None = Field(default=None, max_length=80)
    response_headers: dict[str, str] = Field(default_factory=dict)  # allowlisted only
    request_header_names: tuple[str, ...] = ()


class NavigationRecord(FrozenModel):
    url: str = Field(max_length=2048)
    title: str | None = Field(default=None, max_length=300)
    status: int | None = None
    redirect_chain: tuple[str, ...] = ()
    forms: tuple[FormSchema, ...] = ()
    auth_state: AuthState


class BrowserSessionInfo(FrozenModel):
    session_id: Identifier
    project_id: Identifier
    engagement_id: Identifier
    task_id: Identifier
    decision_id: Identifier
    role_label: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    owner_id: Identifier
    status: SessionStatus
    auth_state: AuthState
    opened_at: datetime
    expires_at: datetime
    idle_expires_at: datetime
    requests_permitted: int = 0
    requests_blocked: int = 0
    status_reason: str | None = None
