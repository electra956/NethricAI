"""Normalised inventory records: the single input shape every recon module consumes.

Records come from imports (passive-source exports, inventory exports, analyst
observations, lab fixtures) or from sanitized browser-workspace capture. They are
untrusted data. Unknown fields are rejected (``extra="forbid"``): a form field with a
``value`` key, for example, is refused rather than silently stored.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from secassess.contracts.common import FrozenModel
from secassess.contracts.recon import FormSchema

MAX_RECORDS = 10_000
MAX_SCRIPT_CHARS = 1_000_000


class DomainRecord(FrozenModel):
    type: Literal["domain"] = "domain"
    name: str = Field(min_length=1, max_length=255)


class ServiceRecord(FrozenModel):
    type: Literal["service"] = "service"
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    service: str | None = Field(default=None, max_length=40)


class HttpRecord(FrozenModel):
    type: Literal["http"] = "http"
    url: str = Field(min_length=1, max_length=4096)
    method: str = Field(default="GET", pattern=r"^[A-Z]{3,7}$")
    status: int | None = Field(default=None, ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)  # sanitized before modules see it
    title: str | None = Field(default=None, max_length=300)
    resource_type: str = Field(default="document", max_length=40)


class EndpointRecord(FrozenModel):
    type: Literal["endpoint"] = "endpoint"
    url: str = Field(min_length=1, max_length=4096)
    method: str = Field(default="GET", pattern=r"^[A-Z]{3,7}$")
    note: str | None = Field(default=None, max_length=300)


class ScriptRecord(FrozenModel):
    type: Literal["script"] = "script"
    url: str = Field(min_length=1, max_length=4096)
    content: str = Field(max_length=MAX_SCRIPT_CHARS)


class FormRecord(FrozenModel):
    type: Literal["form"] = "form"
    form: FormSchema


InventoryRecord = Annotated[
    DomainRecord | ServiceRecord | HttpRecord | EndpointRecord | ScriptRecord | FormRecord,
    Field(discriminator="type"),
]


class InventoryDocument(FrozenModel):
    records: tuple[InventoryRecord, ...] = Field(max_length=MAX_RECORDS)
