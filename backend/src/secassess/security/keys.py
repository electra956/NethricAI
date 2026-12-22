"""Signing keys for independent service identities (policy, approval, audit).

Each identity has its own key so that, e.g., the policy service cannot forge
audit entries and no LLM-facing component can mint approvals or decisions.
Keys never appear in repr/str output.
"""

from __future__ import annotations

import hmac
import os
import secrets
from dataclasses import dataclass, field
from hashlib import sha256


@dataclass(frozen=True)
class SigningKey:
    identity: str
    _material: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self._material) < 32:
            raise ValueError("signing key material must be at least 32 bytes")

    @classmethod
    def generate(cls, identity: str) -> SigningKey:
        return cls(identity, secrets.token_bytes(32))

    @classmethod
    def from_env(cls, identity: str, env_var: str) -> SigningKey:
        raw = os.environ.get(env_var)
        if not raw:
            raise RuntimeError(f"{env_var} is not set")
        return cls(identity, bytes.fromhex(raw))

    def sign(self, data: bytes) -> str:
        return hmac.new(self._material, data, sha256).hexdigest()

    def verify(self, data: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(data), signature)

    def __str__(self) -> str:
        return f"SigningKey(identity={self.identity!r})"
