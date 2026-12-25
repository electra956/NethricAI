"""Typed contracts and provider catalog for the Model Gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class ProviderKind(StrEnum):
    MOCK = "mock"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    AZURE_OPENAI = "azure_openai"
    OPENAI_COMPATIBLE = "openai_compatible"
    OLLAMA = "ollama"


class ModelErrorKind(StrEnum):
    EXTERNAL_PROCESSING_DISABLED = "external_processing_disabled"
    SECRET_MISSING = "secret_missing"  # noqa: S105
    CONFIGURATION_ERROR = "configuration_error"
    AUTH_FAILED = "auth_failed"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    PROVIDER_ERROR = "provider_error"
    NETWORK_ERROR = "network_error"


class ModelError(RuntimeError):
    """Redacted error raised by model providers or the gateway."""

    def __init__(self, kind: ModelErrorKind, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.kind = kind
        self.status_code = status_code


@dataclass(frozen=True)
class ProviderSpec:
    kind: ProviderKind
    display_name: str
    description: str
    external: bool
    requires_api_key: bool
    requires_base_url: bool
    requires_api_version: bool
    default_base_url: str | None
    default_model: str
    sample_models: tuple[str, ...]
    supports_system_prompt: bool = True


PROVIDER_SPECS: dict[ProviderKind, ProviderSpec] = {
    ProviderKind.MOCK: ProviderSpec(
        kind=ProviderKind.MOCK,
        display_name="Deterministic Mock",
        description="Offline deterministic model for setup verification and testing. No API key.",
        external=False,
        requires_api_key=False,
        requires_base_url=False,
        requires_api_version=False,
        default_base_url=None,
        default_model="mock-recon-v1",
        sample_models=(
            "mock-recon-v1",
            "mock-evidence-v1",
            "mock-invalid-json",
            "mock-extra-fields",
            "mock-fail-auth",
            "mock-fail-timeout",
            "mock-fail-rate-limit",
        ),
    ),
    ProviderKind.OPENAI: ProviderSpec(
        kind=ProviderKind.OPENAI,
        display_name="OpenAI",
        description="OpenAI Chat Completions API (api.openai.com). Requires external processing.",
        external=True,
        requires_api_key=True,
        requires_base_url=False,
        requires_api_version=False,
        default_base_url="https://api.openai.com/v1",
        default_model="gpt-4.1-mini",
        sample_models=("gpt-4.1-mini", "gpt-4.1", "o4-mini"),
    ),
    ProviderKind.ANTHROPIC: ProviderSpec(
        kind=ProviderKind.ANTHROPIC,
        display_name="Anthropic",
        description="Anthropic Messages API (api.anthropic.com). Requires external processing.",
        external=True,
        requires_api_key=True,
        requires_base_url=False,
        requires_api_version=False,
        default_base_url="https://api.anthropic.com/v1",
        default_model="claude-sonnet-4-20250514",
        sample_models=("claude-sonnet-4-20250514", "claude-3-5-haiku-latest"),
    ),
    ProviderKind.GEMINI: ProviderSpec(
        kind=ProviderKind.GEMINI,
        display_name="Google Gemini",
        description="Gemini generateContent API (x-goog-api-key header). External processing.",
        external=True,
        requires_api_key=True,
        requires_base_url=False,
        requires_api_version=False,
        default_base_url="https://generativelanguage.googleapis.com/v1beta",
        default_model="gemini-2.5-flash",
        sample_models=("gemini-2.5-flash", "gemini-2.5-pro"),
    ),
    ProviderKind.AZURE_OPENAI: ProviderSpec(
        kind=ProviderKind.AZURE_OPENAI,
        display_name="Azure OpenAI",
        description="Azure OpenAI deployment endpoint (api-key header). External processing.",
        external=True,
        requires_api_key=True,
        requires_base_url=True,
        requires_api_version=True,
        default_base_url=None,
        default_model="gpt-4o-mini",
        sample_models=("gpt-4o-mini", "gpt-4o"),
    ),
    ProviderKind.OPENAI_COMPATIBLE: ProviderSpec(
        kind=ProviderKind.OPENAI_COMPATIBLE,
        display_name="OpenAI-Compatible",
        description="Custom OpenAI-compatible endpoint (vLLM, LM Studio, gateway, router).",
        external=True,
        requires_api_key=False,
        requires_base_url=True,
        requires_api_version=False,
        default_base_url=None,
        default_model="default-model",
        sample_models=(),
    ),
    ProviderKind.OLLAMA: ProviderSpec(
        kind=ProviderKind.OLLAMA,
        display_name="Ollama (Local)",
        description="Local Ollama server (/api/chat). Runs on localhost without external egress.",
        external=False,
        requires_api_key=False,
        requires_base_url=False,
        requires_api_version=False,
        default_base_url="http://localhost:11434",
        default_model="llama3.2",
        sample_models=("llama3.2", "qwen2.5:7b", "mistral"),
    ),
}


@dataclass(frozen=True)
class ModelInvocation:
    system_prompt: str
    user_prompt: str
    max_tokens: int = 256
    temperature: float = 0.0
    timeout_seconds: float = 20.0
    metadata: dict[str, str] = field(default_factory=dict)
    # Ask the provider for a JSON object where it supports that (Ollama, OpenAI, Gemini).
    # Output is still validated against a schema by the caller; this is only a hint.
    json_mode: bool = False


@dataclass(frozen=True)
class ModelResponse:
    provider: ProviderKind
    model: str
    text: str
    latency_ms: int
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    finish_reason: str | None = None
    deterministic: bool = False


@dataclass(frozen=True)
class ModelTestOutcome:
    ok: bool
    provider: ProviderKind
    model: str
    latency_ms: int
    preview: str | None = None
    error_kind: ModelErrorKind | None = None
    error: str | None = None
    deterministic: bool = False
