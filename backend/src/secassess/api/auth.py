"""Authentication primitives: scrypt password hashing and HMAC-signed sessions.

Uses a dedicated `svc.auth` signing key (distinct from policy, approval and audit keys).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.security.keys import SigningKey

SESSION_COOKIE_NAME = "secassess_session"
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return (
        f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
        f"{base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n_s), r=int(r_s), p=int(p_s)
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


@dataclass(frozen=True)
class SessionClaims:
    user_id: str
    email: str
    display_name: str
    roles: frozenset[Role]
    exp: int
    jti: str = ""
    iat: int = 0

    def to_principal(self) -> Principal:
        return Principal(
            id=self.user_id,
            kind=PrincipalKind.HUMAN,
            roles=self.roles,
            display_name=self.display_name,
        )


class TokenService:
    def __init__(self, key: SigningKey, ttl: timedelta = timedelta(hours=12)) -> None:
        self._key = key
        self._ttl = ttl

    def issue(
        self,
        *,
        user_id: str,
        email: str,
        display_name: str,
        roles: frozenset[Role],
    ) -> str:
        now = datetime.now(UTC)
        exp = int((now + self._ttl).timestamp())
        payload = {
            "iat": int(now.timestamp() * 1000),  # milliseconds
            "sub": user_id,
            "email": email,
            "name": display_name,
            "roles": sorted(r.value for r in roles),
            "exp": exp,
            "jti": secrets.token_hex(16),
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = self._key.sign(b64.encode("ascii"))
        return f"{b64}.{sig}"

    def verify(self, token: str) -> SessionClaims | None:
        parts = token.split(".")
        if len(parts) != 2:
            return None
        b64, sig = parts
        if not self._key.verify(b64.encode("ascii"), sig):
            return None
        try:
            pad = "=" * (-len(b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
            exp = int(data["exp"])
            if exp < int(datetime.now(UTC).timestamp()):
                return None
            return SessionClaims(
                user_id=str(data["sub"]),
                email=str(data["email"]),
                display_name=str(data["name"]),
                roles=frozenset(Role(r) for r in data.get("roles", [])),
                exp=exp,
                jti=str(data.get("jti", "")),
                iat=int(data.get("iat", 0)),
            )
        except Exception:
            return None


class LoginThrottle:
    """Fixed-window failed-login limiter per account and per client address (ADR-049).

    In-memory, so it applies per API process; a multi-instance deployment needs a shared
    store (recorded as a residual risk). Successful logins clear the account counter.
    """

    def __init__(self, max_failures: int, window_seconds: int) -> None:
        self._max = max_failures
        self._window = window_seconds
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        kept = [t for t in self._fails.get(key, []) if now - t < self._window]
        self._fails[key] = kept
        return kept

    def blocked(self, *keys: str) -> bool:
        now = time.monotonic()
        with self._lock:
            return any(len(self._recent(k, now)) >= self._max for k in keys)

    def failure(self, *keys: str) -> None:
        now = time.monotonic()
        with self._lock:
            for k in keys:
                self._recent(k, now).append(now)

    def success(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)
