"""Optional, opt-in, redacted run tracing (LangSmith).

* Off by default. Enabled only when the deployment opts in (``SECASSESS_TRACE_EXPORT=langsmith``)
  AND the engagement's ``DataHandling.trace_export_allowed`` is true.
* Only small summaries are exported (node name, iteration, task id, counts, final status),
  each passed through ``redact_value`` and size-bounded. Observation bodies, retrieved
  text, prompts and evidence never leave.
* LangChain's own environment-driven auto-tracing is disabled around every graph
  invocation (``tracing_context(enabled=False)`` in the engine), so the only exporter is
  this one.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any, Protocol
from uuid import uuid4

from secassess.contracts.orchestrator import AuthorizationRef
from secassess.security.egress import EgressDeniedError, require_external_allowed
from secassess.security.redaction import redact_value

MAX_PAYLOAD_CHARS = 2000
_SUMMARY_KEYS = {"status", "status_reason", "iteration", "steps", "gaps", "adaptations"}


class RunTracer(Protocol):
    def node(self, name: str, data: dict[str, Any]) -> None: ...

    def finish(self, status: str, view: dict[str, Any]) -> None: ...


class NullTracer:
    def node(self, name: str, data: dict[str, Any]) -> None:
        return None

    def finish(self, status: str, view: dict[str, Any]) -> None:
        return None


def _bounded(data: dict[str, Any]) -> dict[str, Any]:
    clean = redact_value(data)
    text = json.dumps(clean, default=str, sort_keys=True)
    if len(text) <= MAX_PAYLOAD_CHARS:
        return dict(clean)
    return {"truncated": text[:MAX_PAYLOAD_CHARS]}


class RedactedLangSmithTracer:
    """Writes one parent run plus one child run per node, with redacted summaries."""

    def __init__(self, client: Any, project_name: str, authz: AuthorizationRef) -> None:
        self._client = client
        self._project = project_name
        self._root = str(uuid4())
        self._finished = False
        self._client.create_run(
            id=self._root, name="secassess.orchestrator", run_type="chain",
            project_name=project_name,
            inputs=_bounded({"engagement": authz.engagement_id,
                             "engagement_version": authz.engagement_version}),
        )

    def node(self, name: str, data: dict[str, Any]) -> None:
        self._client.create_run(
            id=str(uuid4()), name=name, run_type="chain", project_name=self._project,
            parent_run_id=self._root, inputs=_bounded(data), outputs={},
        )

    def finish(self, status: str, view: dict[str, Any]) -> None:
        if self._finished:
            return
        self._finished = True
        summary = {k: v for k, v in view.items() if k in _SUMMARY_KEYS}
        summary["gaps"] = [g.get("kind") for g in summary.get("gaps", [])]
        summary["adaptations"] = [a.get("kind") for a in summary.get("adaptations", [])]
        self._client.update_run(self._root, outputs=_bounded({**summary, "status": status}))


def tracer_factory_from_env(
    trace_allowed: Callable[[AuthorizationRef], bool],
    client_factory: Callable[[], Any] | None = None,
) -> Callable[[AuthorizationRef], RunTracer]:
    """Return a factory that yields a redacted LangSmith tracer only when *both* the
    deployment and the engagement opt in; otherwise a NullTracer."""
    enabled = os.environ.get("SECASSESS_TRACE_EXPORT", "").strip().lower() == "langsmith"
    project = os.environ.get("SECASSESS_TRACE_PROJECT", "secassess")

    def factory(authz: AuthorizationRef) -> RunTracer:
        if not enabled or not trace_allowed(authz):
            return NullTracer()
        endpoint = os.environ.get("LANGSMITH_ENDPOINT", "https://api.smith.langchain.com")
        try:
            require_external_allowed(endpoint, "trace export")
        except EgressDeniedError:
            return NullTracer()  # fail closed: no export to a non-allow-listed host
        if client_factory is not None:
            client = client_factory()
        else:
            from langsmith import Client

            client = Client()
        return RedactedLangSmithTracer(client, project, authz)

    return factory
