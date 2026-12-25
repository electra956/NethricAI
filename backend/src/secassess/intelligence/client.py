"""Standard structured model interface (Phase 11.1).

``StructuredModelClient.generate`` is the one way an agent asks a model for help. It:

1. refuses to call when the model is unavailable, the run is cancelled or the kill switch
   is engaged;
2. enforces data handling: an external provider needs project consent, engagement consent
   and the provider on the engagement's allow-list (the gateway re-checks project consent);
3. enforces budgets before the call: the engagement token budget (in-memory policy ledger
   and the durable call records) and the configuration's own token budget;
4. calls the provider through ``ModelGateway.invoke_envelope`` (trusted instructions and
   fenced, redacted untrusted data) with the configured timeout and output limit;
5. accepts output only if it parses as JSON *and* validates against the requested schema;
6. records a sanitized call row, a workflow event and (when both the deployment and the
   engagement opt in) a redacted LangSmith run: identifiers, status, duration and token
   counts only. Prompts, outputs, model reasoning and credentials are never recorded.

It never raises: every outcome is a ``StructuredResult`` with an explicit status.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import ResourceEstimate
from secassess.contracts.common import FrozenModel, Principal, new_id, utcnow
from secassess.contracts.workflow import AgentStatus
from secassess.models.adapters import is_local_endpoint
from secassess.models.gateway import ModelGateway
from secassess.models.types import PROVIDER_SPECS, ModelError, ProviderKind
from secassess.policy.budgets import BudgetExceededError
from secassess.security.egress import EgressDeniedError, require_external_allowed
from secassess.security.prompt_boundary import PromptEnvelope
from secassess.security.redaction import redact_text, redact_value
from secassess.storage.db import Database
from secassess.storage.orm import LlmCallRow
from secassess.wiring import Core
from secassess.workflow.events import Draft, Emitter

from .assignments import Resolution


class CallStatus(StrEnum):
    OK = "ok"
    INVALID_OUTPUT = "invalid_output"
    ERROR = "error"
    BLOCKED = "blocked"  # data-handling consent missing
    BUDGET_EXHAUSTED = "budget_exhausted"
    UNAVAILABLE = "unavailable"  # no usable model assigned
    CANCELLED = "cancelled"


class OutputStatus(StrEnum):
    VALID = "valid"
    INVALID_JSON = "invalid_json"
    SCHEMA_REJECTED = "schema_rejected"
    NOT_PRODUCED = "not_produced"


@dataclass(frozen=True)
class StructuredResult[T: FrozenModel]:
    call_id: str
    status: CallStatus
    output_status: OutputStatus
    output: T | None
    reason: str
    error_kind: str | None = None
    provider: str | None = None
    model: str | None = None
    duration_ms: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def ok(self) -> bool:
        return self.status is CallStatus.OK and self.output is not None


def extract_json(text: str) -> dict[str, Any] | None:
    """The first JSON object in a model reply (tolerates ```json fences and preambles)."""
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        t = t[4:] if t.lower().startswith("json") else t
    start, end = t.find("{"), t.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(t[start:end + 1])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _clip(text: str, n: int) -> str:
    clean, _ = redact_text(text)
    return clean if len(clean) <= n else clean[: n - 1] + "…"


class LlmCallStore:
    """Sanitized call records (metadata only) and token totals for budgets."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def record(self, row: LlmCallRow) -> None:
        try:
            with self._db.session() as s:
                s.add(row)
        except Exception:
            return

    def tokens(self, *, project_id: str, engagement_id: str | None = None,
               config_id: str | None = None) -> int:
        q = select(func.coalesce(func.sum(LlmCallRow.prompt_tokens + LlmCallRow.completion_tokens),
                                 0)).where(LlmCallRow.project_id == project_id)
        if engagement_id is not None:
            q = q.where(LlmCallRow.engagement_id == engagement_id)
        if config_id is not None:
            q = q.where(LlmCallRow.config_id == config_id)
        with self._db.session() as s:
            return int(s.scalar(q) or 0)

    def list(self, *, project_id: str, engagement_id: str | None = None,
             limit: int = 200) -> list[dict[str, Any]]:
        q = select(LlmCallRow).where(LlmCallRow.project_id == project_id)
        if engagement_id is not None:
            q = q.where(LlmCallRow.engagement_id == engagement_id)
        with self._db.session() as s:
            rows = s.scalars(q.order_by(LlmCallRow.at.desc()).limit(limit)).all()
        return [{"id": r.id, "at": r.at.isoformat(), "engagement_id": r.engagement_id,
                 "agent_id": r.agent_id, "config_id": r.config_id, "provider": r.provider,
                 "model": r.model, "status": r.status, "error_kind": r.error_kind,
                 "output_status": r.output_status, "duration_ms": r.duration_ms,
                 "prompt_tokens": r.prompt_tokens, "completion_tokens": r.completion_tokens,
                 "correlation_id": r.correlation_id} for r in rows]

    def usage_by_agent(self, project_id: str) -> dict[str, dict[str, int]]:
        q = (select(LlmCallRow.agent_id, func.count(), func.sum(LlmCallRow.prompt_tokens),
                    func.sum(LlmCallRow.completion_tokens))
             .where(LlmCallRow.project_id == project_id).group_by(LlmCallRow.agent_id))
        with self._db.session() as s:
            return {a: {"calls": int(c), "prompt_tokens": int(p or 0),
                        "completion_tokens": int(o or 0)} for a, c, p, o in s.execute(q).all()}


class LlmTracer:
    """Optional LangSmith export of sanitized call metadata. Off unless the deployment sets
    ``SECASSESS_TRACE_EXPORT=langsmith`` and the engagement allows trace export."""

    def __init__(self, client_factory: Callable[[], Any] | None = None) -> None:
        self._enabled = os.environ.get("SECASSESS_TRACE_EXPORT", "").strip().lower() == "langsmith"
        self._project = os.environ.get("SECASSESS_TRACE_PROJECT", "secassess")
        self._factory = client_factory
        self._client: Any = None

    def record(self, data: dict[str, Any], *, allowed: bool) -> None:
        if not (self._enabled and allowed):
            return
        try:
            require_external_allowed(
                os.environ.get("LANGSMITH_ENDPOINT", "https://api.smith.langchain.com"),
                "trace export")
            if self._client is None:
                if self._factory is not None:
                    self._client = self._factory()
                else:
                    from langsmith import Client

                    self._client = Client()
            self._client.create_run(id=new_id("llm").split("_", 1)[1], name="secassess.llm_call",
                                    run_type="llm", project_name=self._project,
                                    inputs=redact_value({k: v for k, v in data.items()
                                                         if k not in {"outputs"}}),
                                    outputs=redact_value({"status": data.get("status")}))
        except (EgressDeniedError, Exception):
            return


class StructuredModelClient:
    def __init__(self, *, gateway: ModelGateway, calls: LlmCallStore, core: Core,
                 audit: AuditSink, project_external_ok: Callable[[str], bool],
                 events: Emitter | None = None, tracer: LlmTracer | None = None) -> None:
        self._gateway = gateway
        self._calls = calls
        self._core = core
        self._audit = audit
        self._project_ext = project_external_ok
        self._events = events
        self._tracer = tracer or LlmTracer()

    # ---------------------------------------------------------------- helpers
    def _emit(self, *, agent_id: str, project_id: str, engagement_id: str,
              correlation_id: str | None, status: AgentStatus, label: str, summary: str,
              duration_ms: int | None = None, error: str | None = None) -> None:
        if self._events is None:
            return
        try:
            self._events(Draft(agent_id=agent_id, status=status, label=label[:80],
                               summary=summary[:400], kind="llm.call", source="model",
                               project_id=project_id, assessment_id=engagement_id,
                               correlation_id=correlation_id, duration_ms=duration_ms,
                               error=error[:300] if error else None))
        except Exception:
            return

    def _finish[T: FrozenModel](self, res: StructuredResult[T], *, agent_id: str, project_id: str,
                engagement_id: str, config_id: str | None, correlation_id: str | None,
                trace_allowed: bool) -> StructuredResult[T]:
        self._calls.record(LlmCallRow(
            id=res.call_id, at=utcnow(), project_id=project_id, engagement_id=engagement_id,
            agent_id=agent_id, config_id=config_id, provider=res.provider or "-",
            model=res.model or "-", status=res.status.value, error_kind=res.error_kind,
            output_status=res.output_status.value, duration_ms=res.duration_ms,
            prompt_tokens=res.prompt_tokens, completion_tokens=res.completion_tokens,
            correlation_id=correlation_id))
        tokens = res.prompt_tokens + res.completion_tokens
        status = {CallStatus.OK: AgentStatus.COMPLETED, CallStatus.BLOCKED: AgentStatus.DENIED,
                  CallStatus.BUDGET_EXHAUSTED: AgentStatus.BLOCKED,
                  CallStatus.CANCELLED: AgentStatus.CANCELLED,
                  CallStatus.UNAVAILABLE: AgentStatus.SKIPPED}.get(res.status, AgentStatus.FAILED)
        label = (f"Model ok · {tokens} tok" if res.ok else
                 f"Model {res.status.value.replace('_', ' ')}")
        summary = (f"{res.provider or '-'} / {res.model or '-'} · {res.status.value} · "
                   f"output {res.output_status.value} · {res.duration_ms} ms · "
                   f"{res.prompt_tokens}+{res.completion_tokens} tokens")
        self._emit(agent_id=agent_id, project_id=project_id, engagement_id=engagement_id,
                   correlation_id=correlation_id, status=status, label=label, summary=summary,
                   duration_ms=res.duration_ms or None,
                   error=None if res.ok else _clip(res.reason, 300))
        self._tracer.record({"agent_id": agent_id, "model": res.model, "provider": res.provider,
                             "status": res.status.value, "error_kind": res.error_kind,
                             "output_status": res.output_status.value,
                             "duration_ms": res.duration_ms, "prompt_tokens": res.prompt_tokens,
                             "completion_tokens": res.completion_tokens},
                            allowed=trace_allowed)
        return res

    # --------------------------------------------------------------- generate
    def generate[T: FrozenModel](self, *, resolution: Resolution, schema: type[T],
                 envelope: PromptEnvelope,
                 project_id: str, engagement_id: str, actor: Principal,
                 correlation_id: str | None = None,
                 should_stop: Callable[[], bool] = lambda: False) -> StructuredResult[T]:
        call_id = new_id("llm")
        agent_id = resolution.agent_id
        cfg = resolution.config
        rec = self._core.engagements.get(engagement_id)
        trace_allowed = bool(rec and rec.engagement.data_handling.trace_export_allowed)

        def done(status: CallStatus, reason: str, *, error_kind: str | None = None,
                 output_status: OutputStatus = OutputStatus.NOT_PRODUCED, output: T | None = None,
                 duration_ms: int = 0, prompt_tokens: int = 0,
                 completion_tokens: int = 0) -> StructuredResult[T]:
            res: StructuredResult[T] = StructuredResult(
                call_id=call_id, status=status, output_status=output_status, output=output,
                reason=_clip(reason, 400), error_kind=error_kind,
                provider=cfg.provider if cfg else None, model=cfg.model_name if cfg else None,
                duration_ms=duration_ms, prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens)
            return self._finish(res, agent_id=agent_id, project_id=project_id,
                                engagement_id=engagement_id, config_id=cfg.id if cfg else None,
                                correlation_id=correlation_id, trace_allowed=trace_allowed)

        if cfg is None or not resolution.usable:
            return done(CallStatus.UNAVAILABLE, resolution.reason)
        if rec is None or cfg.project_id != project_id:
            return done(CallStatus.BLOCKED, "model configuration and engagement do not match")
        if (self._core.cancellation.killed or should_stop()
                or self._core.cancellation.is_cancelled(engagement_id, call_id)):
            return done(CallStatus.CANCELLED, "cancelled before the model call")

        provider = ProviderKind(cfg.provider)
        external = (PROVIDER_SPECS[provider].external
                    and not is_local_endpoint(provider, cfg.base_url))
        dh = rec.engagement.data_handling
        if external and not (self._project_ext(project_id) and dh.external_processing_allowed
                             and provider.value in dh.allowed_model_providers):
            return done(CallStatus.BLOCKED,
                        f"external provider '{provider.value}' needs project consent, engagement "
                        "consent and the provider on the engagement's allow-list",
                        error_kind="external_processing_disabled")

        system_text, user_text = envelope.render()
        settings = resolution.settings
        estimate = (len(system_text) + len(user_text)) // 4 + settings.max_output_tokens
        budget = rec.engagement.budget
        used = self._calls.tokens(project_id=project_id, engagement_id=engagement_id)
        if used + estimate > budget.max_tokens:
            return done(CallStatus.BUDGET_EXHAUSTED,
                        f"engagement token budget: {used} used + {estimate} estimated > "
                        f"{budget.max_tokens}", error_kind="budget_exhausted")
        if settings.token_budget is not None:
            used_cfg = self._calls.tokens(project_id=project_id, config_id=cfg.id)
            if used_cfg + estimate > settings.token_budget:
                return done(CallStatus.BUDGET_EXHAUSTED,
                            f"model token budget: {used_cfg} used + {estimate} estimated > "
                            f"{settings.token_budget}", error_kind="budget_exhausted")
        try:
            self._core.budgets.consume(
                (rec.engagement.id, rec.engagement.version),
                ResourceEstimate(requests=0, tokens=estimate, wall_seconds=0, tasks=0), budget)
        except BudgetExceededError as exc:
            return done(CallStatus.BUDGET_EXHAUSTED, str(exc), error_kind="budget_exhausted")

        self._emit(agent_id=agent_id, project_id=project_id, engagement_id=engagement_id,
                   correlation_id=correlation_id, status=AgentStatus.EXECUTING,
                   label="Model request",
                   summary=f"{cfg.provider} / {cfg.model_name} · structured "
                           f"{schema.__name__} · ≤{settings.max_output_tokens} output tokens")
        started = time.monotonic()
        try:
            resp = self._gateway.invoke_envelope(
                config=cfg, envelope=envelope, actor=actor,
                external_processing_allowed=external and self._project_ext(project_id),
                max_tokens=settings.max_output_tokens, timeout_seconds=settings.timeout_seconds,
                json_mode=True, audit_details={"agent_id": agent_id,
                                               "engagement_id": engagement_id,
                                               "call_id": call_id})
        except ModelError as exc:
            ms = int((time.monotonic() - started) * 1000)
            self._audit_failure(actor, cfg.project_id, cfg.id, agent_id, call_id, exc.kind.value)
            return done(CallStatus.ERROR, str(exc), error_kind=exc.kind.value, duration_ms=ms)
        except Exception as exc:
            ms = int((time.monotonic() - started) * 1000)
            self._audit_failure(actor, cfg.project_id, cfg.id, agent_id, call_id,
                                "provider_error")
            return done(CallStatus.ERROR, f"unexpected failure ({type(exc).__name__})",
                        error_kind="provider_error", duration_ms=ms)
        ms = int((time.monotonic() - started) * 1000)
        prompt_tokens = resp.prompt_tokens or (len(system_text) + len(user_text)) // 4
        completion_tokens = resp.completion_tokens or max(1, len(resp.text) // 4)
        data = extract_json(resp.text)
        if data is None:
            return done(CallStatus.INVALID_OUTPUT, "model reply was not a JSON object",
                        output_status=OutputStatus.INVALID_JSON, duration_ms=ms,
                        prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)
        try:
            parsed = schema.model_validate(data)
        except ValidationError as exc:
            fields = sorted({".".join(str(p) for p in e["loc"][:2]) for e in exc.errors()})
            return done(CallStatus.INVALID_OUTPUT,
                        f"model output rejected by schema (fields: {', '.join(fields)[:200]})",
                        output_status=OutputStatus.SCHEMA_REJECTED, duration_ms=ms,
                        prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)
        return done(CallStatus.OK, "structured output validated", output=parsed,
                    output_status=OutputStatus.VALID, duration_ms=ms, prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens)

    def _audit_failure(self, actor: Principal, project_id: str, config_id: str, agent_id: str,
                       call_id: str, kind: str) -> None:
        try:
            self._audit.append(actor=actor, action=AuditAction.MODEL_INVOKED, outcome="failed",
                               project_id=project_id, subject_id=config_id,
                               details={"agent_id": agent_id, "call_id": call_id,
                                        "error_kind": kind})
        except Exception:
            return
