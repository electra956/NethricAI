"""Audit events: append-only, hash-chained, signed by the independent audit identity."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field

from .common import FrozenModel, Identifier, PrincipalKind, Sha256Hex

GENESIS_HASH = "0" * 64


class AuditAction(StrEnum):
    ENGAGEMENT_REGISTERED = "engagement.registered"
    ENGAGEMENT_STATUS_CHANGED = "engagement.status_changed"
    APPROVAL_GRANTED = "approval.granted"
    APPROVAL_REFUSED = "approval.refused"
    POLICY_DECISION = "policy.decision"
    EXECUTION_STARTED = "execution.started"
    EXECUTION_REFUSED = "execution.refused"
    EXECUTION_FINISHED = "execution.finished"
    BUDGET_CONSUMED = "budget.consumed"
    CANCELLATION = "cancellation"
    KILL_SWITCH = "kill_switch"
    EVIDENCE_RECORDED = "evidence.recorded"
    REVIEW_RECORDED = "review.recorded"
    AUTH_EVENT = "auth.event"
    PROJECT_CREATED = "project.created"
    PROJECT_UPDATED = "project.updated"
    MODEL_CONFIG_UPDATED = "model.config_updated"
    MODEL_CONFIG_DELETED = "model.config_deleted"
    MODEL_TESTED = "model.tested"
    MODEL_INVOKED = "model.invoked"
    REGISTRY_UPDATED = "registry.updated"
    REGISTRY_REVIEWED = "registry.reviewed"
    REGISTRY_DENIED = "registry.denied"
    TASK_EVENT = "task.event"
    # Phase 3: recon and browser workspace.
    CAPABILITY_ENABLED = "capability.enabled"
    RECON_IMPORT = "recon.import"
    OBSERVATION_RECORDED = "observation.recorded"
    BROWSER_SESSION = "browser.session"
    BROWSER_REQUEST = "browser.request"
    PROTECTIVE_CONTROL = "protective_control.observed"
    # Phase 4: mapping and coverage.
    MAPPING_CORRECTED = "mapping.corrected"
    COVERAGE_UPDATED = "coverage.updated"
    # Phase 5: knowledge, knowledge graph and memory.
    KNOWLEDGE_COLLECTION = "knowledge.collection"
    KNOWLEDGE_DOCUMENT = "knowledge.document"
    KNOWLEDGE_RETRIEVAL = "knowledge.retrieval"
    KNOWLEDGE_ASSIGNMENT = "knowledge.assignment"
    KNOWLEDGE_GRAPH = "knowledge.graph"
    MEMORY = "memory.event"
    SKILL_PROPOSAL = "skill.proposal"
    # Phase 6: orchestrator.
    ORCHESTRATOR_RUN = "orchestrator.run"
    ORCHESTRATOR_TASK = "orchestrator.task"
    ORCHESTRATOR_PLAN = "orchestrator.plan"
    PROMPT_BUILT = "prompt.built"
    # Phase 7: specialist reviews and findings.
    REVIEW_WAVE = "review.wave"
    REVIEW_TASK = "review.task"
    FINDING_CANDIDATE = "finding.candidate"
    FINDING_VERIFIED = "finding.verified"
    FINDING_AUDIT = "finding.audit"
    FINDING_REVIEW = "finding.review"
    # Phase 8: reporting.
    REPORT_GENERATED = "report.generated"
    # Phase 9: operations.
    EVIDENCE_PURGED = "evidence.purged"
    OPERATIONS = "operations"


class AuditEvent(FrozenModel):
    seq: int = Field(ge=0)
    event_id: Identifier
    at: datetime
    actor_id: Identifier
    actor_kind: PrincipalKind
    action: AuditAction
    project_id: Identifier | None = None
    engagement_id: Identifier | None = None
    subject_id: str | None = None
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)  # redacted before construction
    prev_hash: Sha256Hex
    hash: Sha256Hex
    audit_identity: Identifier
    signature: str = Field(min_length=64, max_length=64)
