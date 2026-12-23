"""Deployment profile and production configuration guard (Phase 9, ADR-047).

Settings come from the environment once, at platform build time. In the ``production``
profile, ``production_problems`` lists every unsafe setting, and ``build_platform``
refuses to start while any remain (fail closed). Development keeps permissive defaults
for local work but never opens registration unless asked to.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

_KEY_VARS = ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
             "SECASSESS_AUTH_KEY", "SECASSESS_MASTER_KEY")


def _flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return max(lo, min(hi, v))


def _csv(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(x.strip() for x in os.environ.get(name, default).split(",") if x.strip())


@dataclass(frozen=True)
class DeploymentSettings:
    profile: str = "development"  # development | production
    self_registration: bool = False  # after the bootstrap admin, only admins create users
    cookie_secure: bool = False
    session_hours: int = 12
    login_max_failures: int = 5  # per account and per client within the window
    login_window_seconds: int = 900
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")
    metrics_token: str | None = None  # /metrics is disabled unless a bearer token is set
    allowed_egress_hosts: tuple[str, ...] = ()  # external model/embedding/trace hosts
    database_url: str = ""
    env_keys_present: dict[str, bool] = field(default_factory=dict)
    workers_enabled: bool = False
    hsts: bool = False

    @property
    def production(self) -> bool:
        return self.profile == "production"

    @classmethod
    def from_env(cls) -> DeploymentSettings:
        profile = os.environ.get("SECASSESS_ENV", "development").strip().lower() or "development"
        prod = profile == "production"
        return cls(
            profile=profile,
            self_registration=_flag("SECASSESS_SELF_REGISTRATION", False),
            cookie_secure=_flag("SECASSESS_COOKIE_SECURE", prod),
            session_hours=_int("SECASSESS_SESSION_HOURS", 8 if prod else 12, 1, 24),
            login_max_failures=_int("SECASSESS_LOGIN_MAX_FAILURES", 5, 1, 100),
            login_window_seconds=_int("SECASSESS_LOGIN_WINDOW_SECONDS", 900, 60, 86400),
            cors_origins=_csv("SECASSESS_CORS_ORIGINS",
                              "http://localhost:5173,http://127.0.0.1:5173"),
            metrics_token=os.environ.get("SECASSESS_METRICS_TOKEN") or None,
            allowed_egress_hosts=tuple(h.lower() for h in _csv("SECASSESS_ALLOWED_EGRESS_HOSTS")),
            database_url=os.environ.get("DATABASE_URL")
            or os.environ.get("SECASSESS_DATABASE_URL") or "",
            env_keys_present={k: bool(os.environ.get(k)) for k in _KEY_VARS},
            workers_enabled=_flag("SECASSESS_WORKERS_ENABLED", False),
            hsts=_flag("SECASSESS_HSTS", prod),
        )

    def egress_allowed(self, url: str) -> bool:
        """External (non-loopback) model/embedding/trace endpoints must be allow-listed in
        production. Development keeps the per-project consent checks only."""
        host = (urlparse(url).hostname or "").lower()
        if host in {"localhost", "127.0.0.1", "::1"}:
            return True
        if not self.production:
            return True
        return any(host == h or host.endswith("." + h) for h in self.allowed_egress_hosts)

    def production_problems(self) -> list[str]:
        """Every reason this configuration is unsafe for production (empty = OK)."""
        if not self.production:
            return []
        p: list[str] = []
        missing = [k for k, ok in self.env_keys_present.items() if not ok]
        if missing:
            p.append("missing persistent keys: " + ", ".join(missing))
        if not self.database_url.startswith("postgresql"):
            p.append("production requires PostgreSQL (DATABASE_URL=postgresql+psycopg://...)")
        if "change-me" in self.database_url:
            p.append("database password is a placeholder")
        if self.self_registration:
            p.append("self-registration must be off (SECASSESS_SELF_REGISTRATION)")
        if not self.cookie_secure:
            p.append("session cookies must be Secure (SECASSESS_COOKIE_SECURE)")
        if any(o == "*" or (o.startswith("http://") and "localhost" not in o
               and "127.0.0.1" not in o) for o in self.cors_origins):
            p.append("CORS origins must be explicit HTTPS origins")
        if any("localhost" in o or "127.0.0.1" in o for o in self.cors_origins):
            p.append("CORS origins must not include localhost in production")
        if self.workers_enabled and not _flag("SECASSESS_WORKERS_ACKNOWLEDGED"):
            p.append("workers enabled without SECASSESS_WORKERS_ACKNOWLEDGED=true")
        return p


class ProductionConfigError(RuntimeError):
    pass
