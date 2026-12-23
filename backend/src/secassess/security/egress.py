"""Deterministic egress boundary for optional external data flows (ADR-052).

Model providers, remote embedding services and trace export are the only components that
may send data outside the deployment. Each one passes its endpoint through
``require_external_allowed`` *before* sending anything. Per-project consent
(``external_processing_allowed`` / ``trace_export_allowed``) is checked separately by the
callers; this module adds the deployment-wide host allow-list that production requires.
"""

from __future__ import annotations

import threading
from urllib.parse import urlsplit

from secassess.security.deployment import DeploymentSettings

_lock = threading.Lock()
_settings = DeploymentSettings()


class EgressDeniedError(PermissionError):
    pass


def configure(settings: DeploymentSettings) -> None:
    global _settings
    with _lock:
        _settings = settings


def require_external_allowed(url: str, purpose: str) -> None:
    with _lock:
        settings = _settings
    if not settings.egress_allowed(url):
        host = urlsplit(url).hostname or "?"
        raise EgressDeniedError(
            f"{purpose}: host {host!r} is not in SECASSESS_ALLOWED_EGRESS_HOSTS")
