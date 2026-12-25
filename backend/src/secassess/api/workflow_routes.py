"""Phase 10.5 API: live workflow visualization.

* ``GET  .../engagements/{id}/workflow/architecture``: catalog nodes/edges with runtime
  maturity (capability enabled, browser driver configured, project model configs).
* ``GET  .../engagements/{id}/workflow/state``: latest event per node (refresh recovery).
* ``GET  .../engagements/{id}/workflow/events``: ordered history (replay, catch-up).
* ``GET  .../engagements/{id}/workflow/stream``: Server-Sent Events; resumes after the
  ``Last-Event-ID`` header or ``after`` and closes after ``timeout`` seconds so clients
  reconnect and re-authenticate.
* ``POST .../orchestrator/runs/{run_id}/pause``: stop a running run at its next node
  boundary (human analysts only; resume is the existing human-only endpoint).

All routes sit under ``/projects/{project_id}`` and therefore behind the structural project
guard (ADR-054); an engagement of another project returns 404. Nothing here authorizes or
executes work.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse

from secassess.api.auth import SessionClaims
from secassess.api.platform import Platform
from secassess.orchestrator.engine import OrchestratorError, OrchestratorPermissionError
from secassess.storage.orm import ProjectRow
from secassess.workflow.catalog import RuntimeFacts, architecture


def register_workflow_routes(
    app: FastAPI,
    plat: Platform,
    current_user: Callable[..., SessionClaims],
    require_project: Callable[[str, SessionClaims], ProjectRow],
) -> None:
    base = "/api/v1/projects/{project_id}/engagements/{engagement_id}/workflow"
    store = plat.workflow_events

    def own_engagement(project_id: str, engagement_id: str, user: SessionClaims) -> None:
        require_project(project_id, user)
        if plat.engagements.get_for_project(project_id, engagement_id) is None:
            raise HTTPException(status_code=404, detail="Engagement not found")

    @app.get(base + "/architecture")
    def workflow_architecture(project_id: str, engagement_id: str,
                              user: SessionClaims = Depends(current_user),  # noqa: B008
                              ) -> dict[str, Any]:
        own_engagement(project_id, engagement_id, user)
        facts = RuntimeFacts(
            capability_enabled=plat.core.capabilities.is_enabled,
            browser_driver_configured=plat.browser_driver_factory is not None,
            model_configs=[{"provider": m.provider, "model_name": m.model_name}
                           for m in plat.models.list_for_project(project_id)],
            active_validation_enabled=plat.core.config.active_validation_enabled,
            neo4j_configured=getattr(plat.knowledge_graph, "_mirror", None) is not None,
            agent_models={
                r.agent_id: (f"LLM-enabled ({r.mode.value}) · {r.state.value.replace('_', ' ')}: "
                             f"{r.reason}")
                for r in plat.agent_models.list(project_id) if r.state.value != "rule_based"},
        )
        return architecture(facts)

    @app.get(base + "/state")
    def workflow_state(project_id: str, engagement_id: str,
                       user: SessionClaims = Depends(current_user),  # noqa: B008
                       ) -> dict[str, Any]:
        own_engagement(project_id, engagement_id, user)
        state = store.state(project_id, engagement_id)
        state["runs"] = plat.orchestrator.list_runs(project_id, engagement_id)
        return state

    @app.get(base + "/events")
    def workflow_events(project_id: str, engagement_id: str,
                        after: int = Query(default=0, ge=0),
                        limit: int = Query(default=500, ge=1, le=2000),
                        correlation_id: str | None = Query(default=None, max_length=160),
                        user: SessionClaims = Depends(current_user),  # noqa: B008
                        ) -> list[dict[str, Any]]:
        own_engagement(project_id, engagement_id, user)
        return [e.model_dump(mode="json") for e in store.list(
            project_id, engagement_id, after=after, limit=limit, correlation_id=correlation_id)]

    @app.get(base + "/stream")
    async def workflow_stream(
        request: Request, project_id: str, engagement_id: str,
        after: int = Query(default=0, ge=0),
        timeout: float = Query(default=60.0, ge=1.0, le=300.0),
        last_event_id: str | None = Header(default=None),
        user: SessionClaims = Depends(current_user),  # noqa: B008
    ) -> StreamingResponse:
        await run_in_threadpool(own_engagement, project_id, engagement_id, user)
        cursor = after
        if last_event_id and last_event_id.isdigit():
            cursor = max(cursor, int(last_event_id))

        async def gen() -> AsyncIterator[str]:
            nonlocal cursor
            deadline = time.monotonic() + timeout
            quiet = 0.0
            yield "retry: 2000\n\n"
            while time.monotonic() < deadline:
                if await request.is_disconnected():
                    return
                rows = await run_in_threadpool(store.list, project_id, engagement_id,
                                               after=cursor, limit=200)
                for ev in rows:
                    cursor = ev.seq
                    yield (f"id: {ev.seq}\nevent: workflow\n"
                           f"data: {json.dumps(ev.model_dump(mode='json'))}\n\n")
                if rows:
                    quiet = 0.0
                    continue
                quiet += 0.4
                if quiet >= 10.0:
                    quiet = 0.0
                    yield ": keepalive\n\n"
                await asyncio.sleep(0.4)
            yield f"event: reconnect\ndata: {json.dumps({'after': cursor})}\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.post("/api/v1/projects/{project_id}/orchestrator/runs/{run_id}/pause")
    def pause_run(project_id: str, run_id: str,
                  user: SessionClaims = Depends(current_user),  # noqa: B008
                  ) -> dict[str, Any]:
        require_project(project_id, user)
        if plat.orchestrator.run_project(run_id) != project_id:
            raise HTTPException(status_code=404, detail="Run not found")
        try:
            return plat.orchestrator.pause(run_id, user.to_principal())
        except OrchestratorPermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except OrchestratorError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
