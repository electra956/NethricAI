"""Phase 11.1 API: per-agent model assignment and sanitized model call history.

* ``GET .../agents/models``: every model-capable agent with its mode, assigned model,
  state (rule-based, connected, configured but untested, unavailable) and token usage.
* ``PUT .../agents/{agent_id}/model``: set an agent to ``rules``, ``inherit`` (project
  default) or ``explicit`` (one model configuration of this project). Admin role required.
* ``GET .../engagements/{engagement_id}/llm/calls``: sanitized call records (identifiers,
  status, duration, token counts; never prompts, outputs or credentials).

All routes sit under ``/projects/{project_id}`` behind the structural project guard
(ADR-054). Assigning a model authorizes nothing: model output is a proposal that the
independent verifier and a human reviewer check.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import Field

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.api.schemas import ApiModel
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Role
from secassess.intelligence.assignments import AssignmentError, AssignmentMode, Resolution
from secassess.storage.orm import ProjectRow
from secassess.workflow.catalog import SPECIALIST_INFO


class AssignModelBody(ApiModel):
    mode: AssignmentMode
    config_id: str | None = Field(default=None, max_length=128)


def _names() -> dict[str, str]:
    return {f"specialist.{d.value}": info[0] for d, info in SPECIALIST_INFO.items()}


def resolution_view(r: Resolution, usage: dict[str, int] | None = None,
                    name: str | None = None) -> dict[str, Any]:
    cfg = r.config
    return {
        "agent_id": r.agent_id,
        "name": name or r.agent_id,
        "mode": r.mode.value,
        "state": r.state.value,
        "llm_enabled": r.mode is not AssignmentMode.RULES,
        "usable": r.usable,
        "reason": r.reason,
        "config": None if cfg is None else {
            "id": cfg.id, "display_name": cfg.display_name, "provider": cfg.provider,
            "model_name": cfg.model_name, "enabled": cfg.enabled,
            "last_test_status": cfg.last_test_status},
        "max_output_tokens": r.settings.max_output_tokens,
        "timeout_seconds": r.settings.timeout_seconds,
        "usage": usage or {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0},
    }


def register_intelligence_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    base = "/api/v1/projects/{project_id}"

    @app.get(base + "/agents/models")
    def list_agent_models(project_id: str,
                          user: SessionClaims = Depends(current_user),  # noqa: B008
                          ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        usage = plat.llm_calls.usage_by_agent(project_id)
        names = _names()
        return [resolution_view(r, usage.get(r.agent_id), names.get(r.agent_id))
                for r in plat.agent_models.list(project_id)]

    @app.put(base + "/agents/{agent_id}/model")
    def assign_agent_model(project_id: str, agent_id: str, body: AssignModelBody,
                           user: SessionClaims = Depends(current_user),  # noqa: B008
                           ) -> dict[str, Any]:
        require_project(project_id, user)
        if Role.ADMIN not in user.roles:
            raise HTTPException(status_code=403, detail="Admin role required")
        try:
            r = plat.agent_models.assign(project_id=project_id, agent_id=agent_id,
                                         mode=body.mode, config_id=body.config_id,
                                         updated_by=user.user_id)
        except AssignmentError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        plat.audit_log.append(
            actor=user.to_principal(), action=AuditAction.MODEL_CONFIG_UPDATED,
            outcome="agent_model_assigned", project_id=project_id,
            subject_id=r.config.id if r.config else None,
            details={"agent_id": agent_id, "mode": r.mode.value, "state": r.state.value})
        usage = plat.llm_calls.usage_by_agent(project_id)
        return resolution_view(r, usage.get(agent_id), _names().get(agent_id))

    @app.get(base + "/engagements/{engagement_id}/llm/calls")
    def list_llm_calls(project_id: str, engagement_id: str,
                       limit: int = Query(default=200, ge=1, le=1000),
                       user: SessionClaims = Depends(current_user),  # noqa: B008
                       ) -> list[dict[str, Any]]:
        require_project(project_id, user)
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        return plat.llm_calls.list(project_id=project_id, engagement_id=engagement_id,
                                   limit=limit)
