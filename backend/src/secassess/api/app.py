"""Read-only Phase 1 API. No endpoint can create requests or trigger execution."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

from secassess import POLICY_VERSION, __version__
from secassess.wiring import Core, build_core


def create_app(core: Core | None = None) -> FastAPI:
    core = core or build_core()
    app = FastAPI(title="secassess", version=__version__, docs_url=None, redoc_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/policy/status")
    def policy_status() -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "workers_enabled": core.config.workers_enabled,
            "active_validation_enabled": core.config.active_validation_enabled,
            "kill_switch": core.cancellation.killed,
            "capabilities": [
                {
                    "id": c.id,
                    "category": c.category.value,
                    "risk": c.risk.value,
                    "network": c.network.value,
                    "requires_human_approval": c.requires_human_approval,
                    "enabled": core.capabilities.is_enabled(c.id),
                }
                for c in core.capabilities.catalog()
            ],
        }

    return app
