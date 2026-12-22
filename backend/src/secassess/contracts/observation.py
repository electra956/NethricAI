"""Observations: raw, untrusted material captured during authorized work."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal, Self

from pydantic import Field, model_validator

from .common import FrozenModel, Identifier, Sha256Hex, sha256_hex, utcnow


class SourceKind(StrEnum):
    HTTP_EXCHANGE = "http_exchange"
    BROWSER_SNAPSHOT = "browser_snapshot"
    UPLOADED_DOCUMENT = "uploaded_document"
    TOOL_OUTPUT = "tool_output"
    ANALYST_NOTE = "analyst_note"
    RETRIEVED_KNOWLEDGE = "retrieved_knowledge"


class SourceRef(FrozenModel):
    kind: SourceKind
    uri: str = Field(min_length=1, max_length=2048)
    locator: str | None = Field(default=None, max_length=500, description="line/JSON pointer")
    retrieved_at: datetime = Field(default_factory=utcnow)


class UntrustedContent(FrozenModel):
    """Data that must never be interpreted as instructions or authority.

    The trust label is a fixed literal: no code path can construct trusted content
    from target/tool/document data.
    """

    trust: Literal["untrusted"] = "untrusted"
    media_type: str = Field(min_length=1, max_length=200)
    text: str
    sha256: Sha256Hex

    @classmethod
    def of(cls, text: str, media_type: str = "text/plain") -> UntrustedContent:
        return cls(media_type=media_type, text=text, sha256=sha256_hex(text.encode("utf-8")))

    @model_validator(mode="after")
    def _hash_matches(self) -> Self:
        if sha256_hex(self.text.encode("utf-8")) != self.sha256:
            raise ValueError("content sha256 does not match text bytes")
        return self


class Observation(FrozenModel):
    id: Identifier
    project_id: Identifier
    engagement_id: Identifier
    task_id: Identifier
    decision_id: Identifier  # the authorization decision under which it was captured
    source: SourceRef
    content: UntrustedContent
    redacted: bool = Field(description="True once secret redaction has been applied")
    observed_at: datetime = Field(default_factory=utcnow)
