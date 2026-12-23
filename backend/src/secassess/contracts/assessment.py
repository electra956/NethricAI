"""Specialist reviews, candidate findings, verification and independent audit.

Roles are separate by construction:
* *collection* — recon/browser principals produced the evidence (Phases 3-6);
* *specialist review* — agent principals propose ``CandidateFinding``s from approved
  evidence; they have no tools (results with any unexpected field are rejected);
* *verification* — the deterministic verifier (``svc.verifier``) checks provenance, scope
  binding, byte integrity, sufficiency, objective applicability and support for every
  conclusion;
* *independent audit* — an auditor who is neither the originating agent nor the author;
* *review* — a human reviewer (not the auditor) who must justify the severity before a
  Phase 1 ``Finding`` can become CONFIRMED.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field

from .common import Confidence, FrozenModel, Identifier, Sha256Hex
from .finding import Severity


class SpecialistDomain(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    SESSION = "session"
    API = "api"
    CLIENT_INPUT = "client_input"  # client-side input handling
    SERVER_INPUT = "server_input"  # server-side input handling
    FILE_HANDLING = "file_handling"
    CONFIGURATION = "configuration"
    PRIVACY = "privacy"
    BUSINESS_LOGIC = "business_logic"
    AI_APPLICATION = "ai_application"


class Assertion(FrozenModel):
    """A machine-checkable claim about one stored observation. Every candidate carries at
    least one; the verifier re-reads the observation and rejects the candidate if any
    assertion does not hold (false-positive guard)."""

    observation_id: Identifier
    attribute: str = Field(min_length=1, max_length=64)
    equals: str | int | bool | None


class ImpactAssessment(FrozenModel):
    """Evidence-based impact only. Nothing here may exceed what the graph observed."""

    roles: tuple[str, ...] = ()  # roles *observed* accessing the affected features
    data_categories: tuple[str, ...] = ()  # e.g. credentials, contact_data (from schema)
    workflows: tuple[str, ...] = ()  # workflow node labels containing the feature
    reachability: Literal["observed", "not_established"] = "not_established"
    unauthenticated_reachable: bool = False
    assumptions: tuple[str, ...] = ()  # stated unknowns; never implied compromise


class CandidateFinding(FrozenModel):
    id: Identifier
    fingerprint: Sha256Hex  # duplicate detection: domain + claim key + features + objectives
    project_id: Identifier
    engagement_id: Identifier
    domain: SpecialistDomain
    title: str = Field(min_length=5, max_length=300)
    claim: str = Field(min_length=10, max_length=4000)
    claim_key: str = Field(min_length=1, max_length=200)
    feature_ids: tuple[Identifier, ...] = Field(min_length=1)
    test_case_ids: tuple[str, ...] = Field(min_length=1)
    evidence_ids: tuple[Identifier, ...] = Field(min_length=1)
    assertions: tuple[Assertion, ...] = Field(min_length=1)
    severity_proposed: Severity
    severity_justification: str = Field(min_length=10, max_length=2000)
    confidence: Confidence
    uncertainty: str = Field(min_length=3, max_length=2000)
    missing_evidence: tuple[str, ...] = ()
    impact: ImpactAssessment
    limitations: tuple[str, ...] = Field(min_length=1)
    needs_lab_validation: bool = False  # suggestion only; nothing is ever executed
    produced_by: Identifier  # originating agent
    task_id: Identifier
    wave_id: Identifier
    sightings: int = Field(default=1, ge=1)


class CandidateState(StrEnum):
    SUBMITTED = "submitted"
    VERIFIED = "verified"  # all verification checks passed
    REJECTED = "rejected"  # verification failed (false positive, tampering, unsupported…)
    AUDIT_ACCEPTED = "audit_accepted"
    AUDIT_REJECTED = "audit_rejected"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"
    CONFIRMED = "confirmed"  # independent human reviewer accepted, severity justified
    DISMISSED = "dismissed"  # reviewer rejected


class Check(FrozenModel):
    name: Literal["provenance", "scope_binding", "byte_integrity", "sufficiency",
                  "objective", "assertions", "support", "record_integrity"]
    ok: bool
    detail: str = Field(max_length=500)


class VerificationReport(FrozenModel):
    id: Identifier
    candidate_id: Identifier
    candidate_digest: Sha256Hex
    passed: bool
    checks: tuple[Check, ...]
    verifier: Identifier
    verified_at: datetime


class AuditVerdict(StrEnum):
    ACCEPT_FOR_REVIEW = "accept_for_review"
    REJECT = "reject"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"


class AuditDecision(FrozenModel):
    id: Identifier
    candidate_id: Identifier
    candidate_digest: Sha256Hex
    verification_id: Identifier
    verdict: AuditVerdict
    rationale: str = Field(min_length=5, max_length=2000)
    auditor: Identifier
    auditor_kind: str
    decided_at: datetime


class ReviewTaskStatus(StrEnum):
    COMPLETED = "completed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    FAILED = "failed"
    INVALID = "invalid"  # result failed validation (e.g. requested tools)
    SKIPPED = "skipped"  # dependency not completed or shared budget exhausted
