"""On-disk layout. Everything the CLI writes lives under one home directory.

``NETHRIC_HOME`` overrides the default ``~/.nethric-ai``. Nothing is written outside it,
except what Docker itself stores (images and named volumes).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Paths:
    home: Path

    @classmethod
    def default(cls) -> Paths:
        raw = os.environ.get("NETHRIC_HOME")
        return cls(Path(raw).expanduser() if raw else Path.home() / ".nethric-ai")

    @property
    def config(self) -> Path:
        return self.home / "config.json"

    @property
    def state(self) -> Path:
        return self.home / "state.json"

    @property
    def secrets_dir(self) -> Path:
        return self.home / "secrets"

    @property
    def secrets_env(self) -> Path:
        return self.secrets_dir / "secrets.env"

    @property
    def postgres_password(self) -> Path:
        return self.secrets_dir / "postgres_password"

    @property
    def metrics_token(self) -> Path:
        return self.secrets_dir / "metrics_token"

    @property
    def compose_dir(self) -> Path:
        return self.home / "compose"

    @property
    def tls_dir(self) -> Path:
        return self.home / "tls"

    @property
    def backups(self) -> Path:
        return self.home / "backups"

    @property
    def bundles(self) -> Path:
        return self.home / "support-bundles"

    def ensure(self) -> None:
        for d in (self.home, self.secrets_dir, self.compose_dir, self.tls_dir, self.backups,
                  self.bundles):
            d.mkdir(parents=True, exist_ok=True)
        restrict(self.home, 0o700)  # other local users cannot traverse into the home
        restrict(self.secrets_dir, 0o700)


def restrict(path: Path, mode: int) -> None:
    """Best-effort POSIX permission tightening (no-op semantics on Windows)."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass
