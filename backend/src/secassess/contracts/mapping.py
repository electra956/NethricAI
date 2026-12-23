"""Application graph, analyst corrections, security test-case catalog and coverage.

Every graph node and edge carries a ``basis``:

* ``observed`` — derived deterministically from stored observations / verified captures;
* ``inferred`` — produced by a classifier (rule-based today, model later); always carries
  ``inferred_by``, a rationale and a confidence, and never counts as a fact;
* ``analyst`` — an authorized analyst's correction, carrying the correction id.

Test cases are *review objectives*. The schema has no payload, exploit or request
field (``extra="forbid"``), so a catalog entry cannot smuggle one in.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import ClassVar, Literal

from pydantic import Field

from .common import Confidence, FrozenModel, Identifier, Sha256Hex, canonical_json, sha256_hex
from .recon import AttrValue


class NodeKind(StrEnum):
    FEATURE = "feature"
    PAGE = "page"
    ASSET = "asset"
    ENDPOINT = "endpoint"
    HTTP_METHOD = "http_method"
    FORM = "form"
    SCHEMA_FIELD = "schema_field"
    ROLE = "role"
    WORKFLOW = "workflow"
    AUTH_REQUIREMENT = "auth_requirement"
    EVIDENCE = "evidence"
    TRUST_BOUNDARY = "trust_boundary"


class EdgeKind(StrEnum):
    HOSTS = "hosts"  # asset -> endpoint / page
    SERVED_BY = "served_by"  # page -> endpoint
    HAS_METHOD = "has_method"  # endpoint -> http_method
    HAS_FORM = "has_form"  # page -> form
    HAS_FIELD = "has_field"  # form -> schema_field
    SUBMITS_TO = "submits_to"  # form -> http_method
    NAVIGATES_TO = "navigates_to"  # page -> page (observed navigation/redirect)
    REFERENCES = "references"  # endpoint (script) -> endpoint (static JS reference)
    ACCESSED_BY = "accessed_by"  # http_method -> role (observed 2xx under that role)
    REQUIRES = "requires"  # endpoint -> auth_requirement
    IN_ZONE = "in_zone"  # asset / endpoint -> trust_boundary
    BELONGS_TO = "belongs_to"  # page / endpoint / form -> feature
    STEP_OF = "step_of"  # page -> workflow
    PART_OF = "part_of"  # workflow -> feature
    EVIDENCED_BY = "evidenced_by"  # any -> evidence


class Basis(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    ANALYST = "analyst"


class FeatureType(StrEnum):
    LOGIN = "login"
    MFA = "mfa"
    LOGOUT = "logout"
    REGISTRATION = "registration"
    PASSWORD_RESET = "password_reset"  # noqa: S105 - feature name, not a secret
    USER_PROFILE = "user_profile"
    ADMIN = "admin"
    API = "api"
    SEARCH = "search"
    PRIVACY = "privacy"
    BUSINESS_WORKFLOW = "business_workflow"
    FILE_UPLOAD = "file_upload"
    DASHBOARD = "dashboard"
    CONTENT = "content"
    OTHER = "other"


FEATURE_CATEGORY: dict[FeatureType, str] = {
    FeatureType.LOGIN: "Authentication",
    FeatureType.MFA: "Authentication",
    FeatureType.LOGOUT: "Authentication",
    FeatureType.REGISTRATION: "Authentication",
    FeatureType.PASSWORD_RESET: "Authentication",
    FeatureType.USER_PROFILE: "Account",
    FeatureType.PRIVACY: "Account",
    FeatureType.ADMIN: "Administration",
    FeatureType.API: "API",
    FeatureType.SEARCH: "Content",
    FeatureType.DASHBOARD: "Content",
    FeatureType.CONTENT: "Content",
    FeatureType.FILE_UPLOAD: "Content",
    FeatureType.BUSINESS_WORKFLOW: "Business",
    FeatureType.OTHER: "Other",
}


class GraphNode(FrozenModel):
    id: Identifier
    kind: NodeKind
    key: str = Field(min_length=1, max_length=2048)
    label: str = Field(min_length=1, max_length=300)
    basis: Basis
    confidence: Confidence
    attributes: dict[str, AttrValue] = Field(default_factory=dict)
    observation_ids: tuple[Identifier, ...] = ()
    evidence_ids: tuple[Identifier, ...] = ()
    inferred_by: str | None = Field(default=None, max_length=200)
    rationale: str | None = Field(default=None, max_length=500)
    correction_id: Identifier | None = None


class GraphEdge(FrozenModel):
    id: Identifier
    kind: EdgeKind
    source: Identifier
    target: Identifier
    basis: Basis
    confidence: Confidence
    attributes: dict[str, AttrValue] = Field(default_factory=dict)
    inferred_by: str | None = Field(default=None, max_length=200)
    rationale: str | None = Field(default=None, max_length=500)
    correction_id: Identifier | None = None


class ApplicationGraph(FrozenModel):
    project_id: Identifier
    engagement_id: Identifier
    builder_version: str
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    warnings: tuple[str, ...] = ()
    corrections_applied: tuple[Identifier, ...] = ()


def node_id(project_id: str, engagement_id: str, kind: NodeKind, key: str) -> str:
    return "n_" + sha256_hex(canonical_json([project_id, engagement_id, kind.value, key]))[:32]


def edge_id(source: str, kind: EdgeKind, target: str) -> str:
    return "e_" + sha256_hex(canonical_json([source, kind.value, target]))[:32]


# ---------------------------------------------------------------- analyst corrections
class CorrectionKind(StrEnum):
    SET_FEATURE_TYPE = "set_feature_type"  # target: feature node; value: FeatureType
    RENAME_FEATURE = "rename_feature"  # target: feature node; value: new label
    ASSIGN_FEATURE = "assign_feature"  # target: page/endpoint/form; value: feature node id
    CREATE_FEATURE = "create_feature"  # target: "-"; value: "<type>:<label>"
    SET_AUTH_REQUIREMENT = "set_auth_requirement"  # target: endpoint; value: requirement key
    REJECT_INFERENCE = "reject_inference"  # target: inferred node/edge id; value: "-"


class MappingCorrection(FrozenModel):
    id: Identifier
    project_id: Identifier
    engagement_id: Identifier
    kind: CorrectionKind
    target_id: str = Field(min_length=1, max_length=128)
    value: str = Field(min_length=1, max_length=300)
    reason: str = Field(min_length=3, max_length=1000)
    analyst_id: Identifier
    created_at: datetime


# ------------------------------------------------------------- test-case catalog
class ReviewMethod(StrEnum):
    EVIDENCE_REVIEW = "evidence_review"  # offline review of captured evidence
    ANALYST_MANUAL = "analyst_manual"  # analyst-performed check inside approved scope
    CONFIGURATION_REVIEW = "configuration_review"
    DOCUMENTATION_REVIEW = "documentation_review"
    ISOLATED_LAB = "isolated_lab"  # only ever in an isolated lab engagement


class ApprovalRequirement(StrEnum):
    NONE = "none"  # offline review only
    ANALYST_SESSION = "analyst_session"  # within an approved analyst-led session
    PER_ACTION_APPROVAL = "per_action_approval"  # changes target state: approver sign-off
    ISOLATED_LAB_ONLY = "isolated_lab_only"


class Applicability(FrozenModel):
    feature_types: frozenset[FeatureType] = Field(min_length=1)
    # Conditions are evaluated against the mapped feature; unmet => "conditional".
    requires_password_field: bool = False
    requires_min_roles: int = Field(default=0, ge=0, le=10)
    requires_object_identifier: bool = False
    requires_state_changing_method: bool = False
    note: str | None = Field(default=None, max_length=300)


class TestCase(FrozenModel):
    __test__: ClassVar[bool] = False  # not a pytest class
    id: str = Field(pattern=r"^TC-[A-Z]{2,5}-\d{3}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    title: str = Field(min_length=3, max_length=200)
    objective_area: Literal[
        "authentication",
        "session",
        "password_reset",
        "user_profile",
        "api_authorization",
        "privacy",
        "business_workflow",
        "configuration",
    ]
    security_objective: str = Field(min_length=10, max_length=1000)
    owasp: tuple[str, ...] = ()  # e.g. "A07:2021", "API1:2023" — only when supported
    cwe: tuple[str, ...] = ()  # e.g. "CWE-307" — only when supported
    prerequisites: tuple[str, ...] = Field(min_length=1)
    expected_secure_behavior: tuple[str, ...] = Field(min_length=1)
    evidence_requirements: tuple[str, ...] = Field(min_length=1)
    review_method: ReviewMethod
    applicability: Applicability
    approval_requirement: ApprovalRequirement
    limitations: tuple[str, ...] = Field(min_length=1)


class TestCaseCatalog(FrozenModel):
    __test__: ClassVar[bool] = False
    catalog_id: str = Field(min_length=1, max_length=100)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    reviewed_by: str = Field(min_length=1, max_length=200)
    reference_note: str = Field(min_length=1, max_length=1000)
    test_cases: tuple[TestCase, ...] = Field(min_length=1)


# ---------------------------------------------------------------------- coverage
class CoverageState(StrEnum):
    NOT_ASSESSED = "not_assessed"
    PLANNED = "planned"
    PENDING_APPROVAL = "pending_approval"
    IN_PROGRESS = "in_progress"
    PASSED = "passed"
    FAILED = "failed"
    BLOCKED = "blocked"
    NOT_APPLICABLE = "not_applicable"
    INCONCLUSIVE = "inconclusive"


class Applicable(StrEnum):
    APPLICABLE = "applicable"
    CONDITIONAL = "conditional"  # feature type matches; a prerequisite was not observed


class CoverageRecord(FrozenModel):
    project_id: Identifier
    engagement_id: Identifier
    feature_id: Identifier
    test_case_id: str
    test_case_version: str
    test_case_digest: Sha256Hex
    state: CoverageState
    reason: str | None = Field(default=None, max_length=1000)
    evidence_ids: tuple[Identifier, ...] = ()
    updated_by: Identifier
    updated_at: datetime
    requested_by: Identifier | None = None  # who moved it to pending_approval
    approved_by: Identifier | None = None
