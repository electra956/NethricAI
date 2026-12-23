"""Shared primitives for all contracts."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    StringConstraints,
    field_serializer,
)

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")]


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"


def utcnow() -> datetime:
    return datetime.now(UTC)


def canonical_json(data: Any) -> bytes:
    """Deterministic JSON encoding used for digests and signatures."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FrozenModel(BaseModel):
    """Immutable, strict-by-default base. Unknown fields are rejected."""

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)

    @field_serializer("*", mode="wrap", when_used="json")
    def _deterministic_sets(self, value: Any, handler: SerializerFunctionWrapHandler) -> Any:
        """Serialise set-valued fields in sorted order.

        Set iteration order depends on the per-process string hash seed, so without this
        digests of models holding multi-element sets (e.g. an engagement's capabilities)
        would differ between processes and pinned digests would not survive a restart.
        """
        out = handler(value)
        if isinstance(value, set | frozenset) and isinstance(out, list):
            return sorted(out, key=lambda item: canonical_json(item))
        return out

    def digest(self) -> str:
        return sha256_hex(canonical_json(self.model_dump(mode="json")))


class PrincipalKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"  # LLM-driven component; may *request*, never approve
    SYSTEM = "system"  # deterministic service (policy, audit, scheduler)


class Role(StrEnum):
    ENGAGEMENT_APPROVER = "engagement_approver"
    ACTION_APPROVER = "action_approver"
    ANALYST = "analyst"
    REVIEWER = "reviewer"
    ADMIN = "admin"


class Principal(FrozenModel):
    id: Identifier
    kind: PrincipalKind
    roles: frozenset[Role] = Field(default_factory=frozenset)
    display_name: str | None = None

    def has_role(self, role: Role) -> bool:
        # Only humans can hold approval/review authority, regardless of what was assigned.
        if role in {Role.ENGAGEMENT_APPROVER, Role.ACTION_APPROVER, Role.REVIEWER}:
            return self.kind is PrincipalKind.HUMAN and role in self.roles
        return role in self.roles


class Confidence(StrEnum):
    """Analyst-facing confidence. Never implies certainty or exploitability."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
