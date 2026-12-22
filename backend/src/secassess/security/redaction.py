"""Secret redaction for anything that leaves the execution layer.

Applied before content reaches model prompts, traces, audit details, logs or
exports. Pattern-based redaction is best-effort defence in depth: the primary
control is that secrets are held as SecretRef handles and never placed in
prompt-bound or log-bound structures in the first place.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|api[-_]?key|auth(orization)?|cookie|session|"
    r"credential|private[-_]?key|bearer)",
    re.IGNORECASE,
)

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:.*$"),
    re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]{8,}"),
    re.compile(r"\beyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}\b"),  # JWT
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),  # common LLM provider key shape
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),  # GitHub tokens
    re.compile(
        r"(?i)\b(pass(word|wd)?|secret|token|api[-_]?key|access[-_]?key|session(id)?)"
        r"\s*[=:]\s*[^\s&\"',;]+"
    ),
)


def redact_text(text: str) -> tuple[str, int]:
    count = 0
    for pattern in _PATTERNS:
        text, n = pattern.subn(REDACTED, text)
        count += n
    return text, count


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)[0]
    if isinstance(value, Mapping):
        return {
            k: (REDACTED if _SENSITIVE_KEY.search(str(k)) else redact_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_value(v) for v in value]
    return value


@dataclass(frozen=True)
class SecretRef:
    """Opaque handle to a secret held by the execution layer's vault."""

    ref_id: str
    project_id: str
    label: str

    def __str__(self) -> str:
        return f"secret://{self.project_id}/{self.ref_id}"


@dataclass
class InMemorySecretVault:
    """Project-isolated secret store. Only the execution layer may call resolve()."""

    _store: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)
    _counter: int = 0

    def put(self, project_id: str, label: str, value: str) -> SecretRef:
        self._counter += 1
        ref = SecretRef(ref_id=f"s{self._counter}", project_id=project_id, label=label)
        self._store[(project_id, ref.ref_id)] = value
        return ref

    def resolve(self, ref: SecretRef, *, project_id: str) -> str:
        if ref.project_id != project_id:
            raise PermissionError("secret belongs to a different project")
        return self._store[(project_id, ref.ref_id)]
