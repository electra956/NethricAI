"""Project: the isolation unit for data, sessions, secrets and engagements."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from .common import FrozenModel, Identifier, utcnow


class DataClassification(StrEnum):
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    CLIENT_RESTRICTED = "client_restricted"


class Project(FrozenModel):
    id: Identifier
    name: str = Field(min_length=1, max_length=200)
    owner_id: Identifier
    classification: DataClassification = DataClassification.CLIENT_RESTRICTED
    # Isolation namespace used to partition storage, caches, vector indexes and sessions.
    namespace: Identifier
    # Default-deny: client content never leaves the deployment unless explicitly allowed.
    external_processing_allowed: bool = False
    created_at: datetime = Field(default_factory=utcnow)
