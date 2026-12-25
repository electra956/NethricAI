"""Provider-agnostic ModelGateway enforcing trust, data-handling and secret boundaries."""

from __future__ import annotations

import httpx

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal
from secassess.security.prompt_boundary import PromptEnvelope
from secassess.security.redaction import redact_text
from secassess.storage.orm import ModelConfigRow
from secassess.storage.secret_vault import DatabaseSecretVault

from .adapters import build_adapter, is_local_endpoint
from .types import (
    PROVIDER_SPECS,
    ModelError,
    ModelErrorKind,
    ModelInvocation,
    ModelResponse,
    ModelTestOutcome,
    ProviderKind,
)


class ModelGateway:
    """Single entry point for all model calls.

    Enforces:
    - External providers require project ``external_processing_allowed=True``.
    - Secrets are resolved from DatabaseSecretVault only inside this layer and
      are never returned, logged, traced or included in error strings.
    - Prompt invocations go through ``PromptEnvelope`` so trusted instructions
      stay strictly separate from fenced, redacted untrusted data.
    """

    def __init__(
        self,
        *,
        vault: DatabaseSecretVault,
        audit: AuditSink,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._vault = vault
        self._audit = audit
        self._transport = transport

    def _resolve_secret(self, config: ModelConfigRow) -> str | None:
        if not config.secret_ref_id:
            return None
        return self._vault.resolve(config.secret_ref_id, project_id=config.project_id)

    def _check_egress(
        self, config: ModelConfigRow, *, external_processing_allowed: bool
    ) -> ProviderKind:
        provider = ProviderKind(config.provider)
        spec = PROVIDER_SPECS[provider]
        is_external = spec.external and not is_local_endpoint(provider, config.base_url)
        if is_external and not external_processing_allowed:
            raise ModelError(
                ModelErrorKind.EXTERNAL_PROCESSING_DISABLED,
                f"External provider '{provider.value}' is blocked because "
                "external_processing_allowed is disabled for this project.",
            )
        return provider

    def invoke_envelope(
        self,
        *,
        config: ModelConfigRow,
        envelope: PromptEnvelope,
        actor: Principal,
        external_processing_allowed: bool,
        max_tokens: int = 256,
        temperature: float = 0.0,
        timeout_seconds: float = 20.0,
        json_mode: bool = False,
        audit_details: dict[str, object] | None = None,
    ) -> ModelResponse:
        provider = self._check_egress(
            config, external_processing_allowed=external_processing_allowed
        )
        system_text, user_text = envelope.render()
        api_key = self._resolve_secret(config)
        adapter = build_adapter(
            provider=provider,
            model=config.model_name,
            api_key=api_key,
            base_url=config.base_url,
            api_version=config.api_version,
            transport=self._transport,
        )
        response = adapter.invoke(
            ModelInvocation(
                system_prompt=system_text,
                user_prompt=user_text,
                max_tokens=max_tokens,
                temperature=temperature,
                timeout_seconds=timeout_seconds,
                json_mode=json_mode,
            )
        )
        self._audit.append(
            actor=actor,
            action=AuditAction.MODEL_INVOKED,
            outcome="ok",
            project_id=config.project_id,
            subject_id=config.id,
            details={
                "provider": provider.value,
                "model": config.model_name,
                "latency_ms": response.latency_ms,
                "prompt_redactions": envelope.redactions,
                "deterministic": response.deterministic,
                "system_prompt_id": envelope.system.prompt_id,
                "system_prompt_version": envelope.system.version,
                "system_prompt_digest": envelope.system.reviewed_digest,
                "prompt_tokens": response.prompt_tokens,
                "completion_tokens": response.completion_tokens,
                **(audit_details or {}),
            },
        )
        return response

    def test_config(
        self,
        *,
        config: ModelConfigRow,
        actor: Principal,
        external_processing_allowed: bool,
    ) -> ModelTestOutcome:
        provider = ProviderKind(config.provider)
        api_key: str | None = None
        try:
            self._check_egress(config, external_processing_allowed=external_processing_allowed)
            api_key = self._resolve_secret(config)
            adapter = build_adapter(
                provider=provider,
                model=config.model_name,
                api_key=api_key,
                base_url=config.base_url,
                api_version=config.api_version,
                transport=self._transport,
            )
            resp = adapter.invoke(
                ModelInvocation(
                    system_prompt=(
                        "You are a connectivity verification probe for secassess. "
                        "Reply concisely confirming readiness. Do not claim authorization."
                    ),
                    user_prompt="Reply with 'ok' and confirm no tools were executed.",
                    max_tokens=32,
                    temperature=0.0,
                    timeout_seconds=_test_timeout(config),
                )
            )
            preview = redact_text(resp.text)[0][:240]
            outcome = ModelTestOutcome(
                ok=True,
                provider=provider,
                model=config.model_name,
                latency_ms=resp.latency_ms,
                preview=preview,
                deterministic=resp.deterministic,
            )
        except ModelError as exc:
            err = exc_msg = str(exc)
            if api_key and api_key in exc_msg:
                err = exc_msg.replace(api_key, "[REDACTED]")
            err, _ = redact_text(err)
            outcome = ModelTestOutcome(
                ok=False,
                provider=provider,
                model=config.model_name,
                latency_ms=0,
                error_kind=exc.kind,
                error=err,
            )
        except Exception as exc:
            err = f"Unexpected failure ({type(exc).__name__})"
            outcome = ModelTestOutcome(
                ok=False,
                provider=provider,
                model=config.model_name,
                latency_ms=0,
                error_kind=ModelErrorKind.PROVIDER_ERROR,
                error=err,
            )
        self._audit.append(
            actor=actor,
            action=AuditAction.MODEL_TESTED,
            outcome="ok" if outcome.ok else "failed",
            project_id=config.project_id,
            subject_id=config.id,
            details={
                "provider": provider.value,
                "model": config.model_name,
                "latency_ms": outcome.latency_ms,
                "error_kind": outcome.error_kind.value if outcome.error_kind else None,
                "deterministic": outcome.deterministic,
            },
        )
        return outcome


def _test_timeout(config: ModelConfigRow) -> float:
    """Connection tests use the configuration's timeout (Phase 11.1), so a local model that
    needs time to load is not reported as unreachable. Default 15 s; bounded 1-300 s."""
    raw = (config.settings_json or {}).get("timeout_seconds")
    try:
        return min(300.0, max(1.0, float(raw))) if raw is not None else 15.0
    except (TypeError, ValueError):
        return 15.0
