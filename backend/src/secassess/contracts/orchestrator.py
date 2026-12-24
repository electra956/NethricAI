"""Orchestrator contracts: typed tasks, run outcomes, authorization reference, manifests.

Task kinds are a closed enum: there is no shell, generic network or exploitation task, and
a planner (rule-based or model-assisted) can only propose these kinds. The authorization
reference is captured at run start and re-checked before every step; replanning can never
change it.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field

from .common import FrozenModel, Identifier, Sha256Hex


class TaskKind(StrEnum):
    INVENTORY = "inventory"  # delegate an analyst-supplied source to the Recon Agent
    NORMALIZE = "normalize"
    MAP_FEATURES = "map_features"
    RETRIEVE_KNOWLEDGE = "retrieve_knowledge"
    RECOMMEND_TESTS = "recommend_tests"
    POLICY_REVIEW = "policy_review"  # follow-up ActionRequests -> policy -> human approval


class TaskState(StrEnum):
    PENDING = "pending"
    DONE = "done"
    FAILED = "failed"  # retries exhausted
    DENIED = "denied"  # policy said no
    REJECTED = "rejected"  # a human said no
    SKIPPED = "skipped"  # dependency failed or adaptation removed it
    BLOCKED = "blocked"


TERMINAL_TASK_STATES = frozenset({TaskState.DONE, TaskState.FAILED, TaskState.DENIED,
                                  TaskState.REJECTED, TaskState.SKIPPED, TaskState.BLOCKED})


class RunStatus(StrEnum):
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"  # interrupted at a human approval point
    PAUSED = "paused"  # interrupted at a node boundary by an analyst (Phase 10.5)
    COMPLETED = "completed"
    PARTIAL = "partial"  # finished, but some work was denied, rejected, failed or gapped
    BLOCKED = "blocked"  # cannot continue: scope invalid, kill switch, budget, ...
    INCONCLUSIVE = "inconclusive"  # finished without enough evidence to say anything
    CANCELLED = "cancelled"


FINAL_RUN_STATES = frozenset({RunStatus.COMPLETED, RunStatus.PARTIAL, RunStatus.BLOCKED,
                              RunStatus.INCONCLUSIVE, RunStatus.CANCELLED})


class FollowUpStatus(StrEnum):
    NEEDS_APPROVAL = "needs_approval"
    APPROVED_FOR_ANALYST = "approved_for_analyst"  # ALLOW decision; the analyst executes
    DENIED = "denied"
    REJECTED = "rejected"
    STALE_APPROVAL = "stale_approval"
    SKIPPED = "skipped"  # adaptation (e.g. protective control) removed it


class AuthorizationRef(FrozenModel):
    """Immutable reference to the approved engagement this run works under."""

    project_id: Identifier
    engagement_id: Identifier
    engagement_version: int = Field(ge=1)
    engagement_digest: Sha256Hex
    environment: str


class RunBudget(FrozenModel):
    max_steps: int = Field(default=60, ge=1, le=1000)
    max_iterations: int = Field(default=3, ge=1, le=10)
    max_attempts: int = Field(default=2, ge=1, le=5)  # per task, transient failures only
    max_follow_ups: int = Field(default=5, ge=0, le=50)
    max_knowledge_chars: int = Field(default=6000, ge=0, le=50_000)
    max_model_tokens: int = Field(default=2000, ge=0, le=100_000)


class InventorySource(FrozenModel):
    """An analyst-supplied, approved inventory input. Planners cannot add sources."""

    id: Identifier
    origin: str
    source_label: str = Field(min_length=1, max_length=200)
    format: str
    content: str = Field(min_length=1, max_length=5_000_000)


class PromptManifest(FrozenModel):
    role: str
    task_kind: str
    prompts: tuple[str, ...]  # "id@version#digest12"
    skills: tuple[str, ...]
    knowledge_chunks: tuple[str, ...]
    system_digest: Sha256Hex
    state_digest: Sha256Hex
    untrusted_chars: int
    truncated: bool


class ProposalRejection(FrozenModel):
    proposal: dict[str, Any]
    reason: str
