"""Workflow visualization contracts (Phase 10.5).

Workflow events are *operational telemetry* for the live workflow visualizer. They are
derived from real execution (orchestrator graph nodes, specialist review tasks) and from
the hash-chained audit log. They never authorize anything, are not a compliance record
(the audit log is), and carry only bounded, redacted summaries and identifiers: no
observation bodies, prompts, credentials, cookies or evidence content.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from .common import FrozenModel, Identifier


class AgentStatus(StrEnum):
    """Display status of a workflow node. Colour is never the only signal: every status
    has a text label and an icon in the UI."""

    IDLE = "idle"  # gray
    QUEUED = "queued"  # gray
    UNAVAILABLE = "unavailable"  # gray
    SKIPPED = "skipped"  # gray
    CANCELLED = "cancelled"  # gray
    READY = "ready"  # blue
    PLANNING = "planning"  # violet: rule-based planning / evaluation step
    EXECUTING = "executing"  # cyan: an approved task is running
    COMPLETED = "completed"  # green
    AWAITING_APPROVAL = "awaiting_approval"  # amber
    BLOCKED = "blocked"  # amber
    FAILED = "failed"  # red
    DENIED = "denied"  # red


ACTIVE_STATUSES = frozenset({AgentStatus.PLANNING, AgentStatus.EXECUTING})


class Maturity(StrEnum):
    OPERATIONAL = "operational"
    EXPERIMENTAL = "experimental"
    PLANNED = "planned"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"


class Feedback(StrEnum):
    REPLAN = "replan"
    MISSING_EVIDENCE = "missing_evidence"
    ANALYST_INPUT = "analyst_input"


class WorkflowEvent(FrozenModel):
    seq: int = Field(ge=1)
    event_id: Identifier
    at: datetime
    project_id: Identifier
    assessment_id: Identifier  # the approved engagement the work ran under
    correlation_id: str | None = Field(default=None, max_length=160)  # run id or wave id
    agent_id: Identifier  # a workflow node id from the catalog
    task_id: str | None = Field(default=None, max_length=200)
    kind: str = Field(max_length=64)  # e.g. node.started, review.task, audit:finding.verified
    prev_status: AgentStatus | None = None
    status: AgentStatus
    label: str = Field(max_length=80)  # short human-readable status text
    summary: str = Field(max_length=400)  # redacted, bounded activity summary
    duration_ms: int | None = Field(default=None, ge=0)
    evidence_refs: tuple[str, ...] = ()
    error: str | None = Field(default=None, max_length=300)
    feedback: Feedback | None = None
    source: str = Field(max_length=32)  # "orchestrator", "review_wave" or "audit"
    audit_seq: int | None = None
