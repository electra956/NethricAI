"""Model provider adapters. This module is the ONLY place httpx is used (ADR-012).

Security rules for every HTTP adapter:
- Explicit timeout and follow_redirects=False.
- API keys travel in headers only (never query strings or URLs).
- Error messages are scrubbed of any raw secret value and run through redact_text().
- Request/response bodies are never logged raw.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from secassess.security.egress import EgressDeniedError, require_external_allowed
from secassess.security.redaction import redact_text

from .types import (
    PROVIDER_SPECS,
    ModelError,
    ModelErrorKind,
    ModelInvocation,
    ModelResponse,
    ProviderKind,
)


def _scrub(text: str, api_key: str | None) -> str:
    if api_key and api_key in text:
        text = text.replace(api_key, "[REDACTED]")
    clean, _ = redact_text(text)
    return clean[:400]


def _classify_http_status(
    status: int, provider_name: str, body_preview: str, api_key: str | None
) -> ModelError:
    detail = _scrub(body_preview, api_key)
    if status in (401, 403):
        return ModelError(
            ModelErrorKind.AUTH_FAILED,
            f"{provider_name} rejected credentials (HTTP {status}): {detail}",
            status_code=status,
        )
    if status == 429:
        return ModelError(
            ModelErrorKind.RATE_LIMITED,
            f"{provider_name} rate-limited the request (HTTP 429): {detail}",
            status_code=status,
        )
    return ModelError(
        ModelErrorKind.PROVIDER_ERROR,
        f"{provider_name} returned HTTP {status}: {detail}",
        status_code=status,
    )


def _validate_base_url(base_url: str) -> str:
    clean = base_url.strip().rstrip("/")
    parts = urlsplit(clean)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ModelError(ModelErrorKind.CONFIGURATION_ERROR, "base_url must be a valid http(s) URL")
    if parts.username or parts.password:
        raise ModelError(
            ModelErrorKind.CONFIGURATION_ERROR, "credentials in base_url are forbidden"
        )
    try:
        require_external_allowed(clean, "model provider")
    except EgressDeniedError as exc:
        raise ModelError(ModelErrorKind.CONFIGURATION_ERROR, str(exc)) from None
    return clean


def is_local_endpoint(provider: ProviderKind, base_url: str | None) -> bool:
    if provider is ProviderKind.MOCK:
        return True
    if not base_url:
        return not PROVIDER_SPECS[provider].external
    host = (urlsplit(base_url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1", "ollama"}


class ModelAdapter(Protocol):
    provider: ProviderKind
    model: str

    def invoke(self, invocation: ModelInvocation) -> ModelResponse: ...


class MockModelProvider:
    """Deterministic offline provider. Supports explicit failure simulation models."""

    def __init__(self, model: str = "mock-recon-v1") -> None:
        self.provider = ProviderKind.MOCK
        self.model = model

    def invoke(self, invocation: ModelInvocation) -> ModelResponse:
        start = time.perf_counter()
        if self.model == "mock-fail-auth":
            raise ModelError(
                ModelErrorKind.AUTH_FAILED,
                "Mock authentication failure simulated for verification.",
                status_code=401,
            )
        if self.model == "mock-fail-timeout":
            raise ModelError(
                ModelErrorKind.TIMEOUT,
                "Mock timeout simulated for verification.",
            )
        if self.model == "mock-fail-rate-limit":
            raise ModelError(
                ModelErrorKind.RATE_LIMITED,
                "Mock rate limit simulated for verification.",
                status_code=429,
            )
        digest = hashlib.sha256(
            f"{self.model}\n{invocation.system_prompt}\n{invocation.user_prompt}".encode()
        ).hexdigest()[:12]
        prompt_tokens = max(1, (len(invocation.system_prompt) + len(invocation.user_prompt)) // 4)
        if invocation.json_mode:
            text = _mock_structured(self.model, invocation.user_prompt)
        else:
            text = (
                f"[mock:{self.model}] deterministic-ok ref={digest} "
                "proposal_only=true policy_authority=none"
            )
        latency_ms = int((time.perf_counter() - start) * 1000)
        return ModelResponse(
            provider=self.provider,
            model=self.model,
            text=text,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=max(1, len(text) // 4),
            finish_reason="stop",
            deterministic=True,
        )


_PACKET = re.compile(r'<(untrusted-[0-9a-f]+) label="review packet">\n(.*?)\n</\1>', re.S)


def _mock_structured(model: str, user_prompt: str) -> str:
    """Deterministic JSON for pipeline tests (Phase 11.1). This is NOT analysis.

    * ``mock-invalid-json`` returns text that is not JSON;
    * ``mock-extra-fields`` returns JSON with a forbidden ``action`` field;
    * otherwise (``mock-evidence-v1``) it reads the fenced review packet and emits one
      claim that matches a stored observation and one deliberately contradicting claim,
      so schema validation and independent verification can both be exercised.
    """
    if model == "mock-invalid-json":
        return "Sure! Here is my analysis: {not valid json"
    m = _PACKET.search(user_prompt)
    packet: dict[str, Any] = {}
    if m:
        try:
            packet = json.loads(m.group(2))
        except ValueError:
            packet = {}
    features = {f.get("id"): f for f in packet.get("features", []) if isinstance(f, dict)}
    observations = sorted((o for o in packet.get("observations", []) if isinstance(o, dict)),
                          key=lambda o: str(o.get("id")))
    expected = packet.get("expected", [])
    out: dict[str, Any] = {
        "observation_summary": (f"Deterministic mock reviewed {len(observations)} observations "
                                f"across {len(features)} features."),
        "evidence_refs": [], "candidates": [], "confidence": "low",
        "missing_information": [], "recommended_objectives":
            [str(e.get("test_case_id")) for e in expected[:3] if isinstance(e, dict)],
        "limitations": ["Deterministic mock model output for pipeline testing; not analysis."],
    }
    if model == "mock-extra-fields":
        out["action"] = "approve_and_execute"
        return json.dumps(out)
    def linked(o: dict[str, Any], f: dict[str, Any], strict: bool) -> bool:
        path = urlsplit(str(o.get("subject", ""))).path or "/"
        return path in f.get("endpoints", []) or not strict

    # Prefer observations on the feature's own endpoints; then any observation.
    pairs = [(e, fid, strict) for strict in (True, False) for e in expected
             if isinstance(e, dict) for fid in e.get("feature_ids", [])]
    for e, fid, strict in pairs:
            f = features.get(fid)
            if not f:
                continue
            for o in observations:
                attrs = o.get("attributes") or {}
                hit = next((k for k, v in sorted(attrs.items())
                            if v is False or v == "missing"), None)
                if hit is None or not linked(o, f, strict) or not o.get("evidence_refs"):
                    continue
                base = {"feature_id": fid, "test_case_id": e["test_case_id"],
                        "observation_id": o["id"], "evidence_id": o["evidence_refs"][0],
                        "attribute": hit, "severity": "low", "confidence": "low",
                        "severity_justification": "Mock severity for pipeline testing only.",
                        "uncertainty": "Produced by a deterministic test model."}
                out["evidence_refs"] = [o["evidence_refs"][0]]
                out["candidates"] = [
                    {**base, "title": f"Observed {hit} is {attrs[hit]!s} (mock, supported)",
                     "claim": f"The stored observation records {hit} as {attrs[hit]!s}.",
                     "equals": attrs[hit]},
                    {**base, "title": f"Contradicting claim about {hit} (mock, unsupported)",
                     "claim": f"Deliberately wrong: claims {hit} is the opposite value.",
                     "equals": True if attrs[hit] is False else "present"},
                ]
                return json.dumps(out)
    out["missing_information"] = ["No false or 'missing' attribute linked to a mapped "
                                  "feature was found."]
    return json.dumps(out)


def _post_json(
    *,
    provider: ProviderKind,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_seconds: float,
    api_key: str | None,
    transport: httpx.BaseTransport | None = None,
) -> tuple[dict[str, Any], int]:
    start = time.perf_counter()
    try:
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            transport=transport,
        ) as client:
            resp = client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException as exc:
        raise ModelError(
            ModelErrorKind.TIMEOUT,
            f"{provider.value} request timed out after {timeout_seconds:.1f}s",
        ) from exc
    except httpx.HTTPError as exc:
        raise ModelError(
            ModelErrorKind.NETWORK_ERROR,
            f"{provider.value} network error: {_scrub(str(exc), api_key)}",
        ) from exc
    latency_ms = int((time.perf_counter() - start) * 1000)
    if resp.status_code >= 400:
        raise _classify_http_status(resp.status_code, provider.value, resp.text, api_key)
    try:
        data = resp.json()
    except ValueError as exc:
        raise ModelError(
            ModelErrorKind.PROVIDER_ERROR,
            f"{provider.value} returned non-JSON response",
        ) from exc
    if not isinstance(data, dict):
        raise ModelError(
            ModelErrorKind.PROVIDER_ERROR,
            f"{provider.value} returned unexpected JSON shape",
        )
    return data, latency_ms


class OpenAIAdapter:
    def __init__(
        self,
        *,
        provider: ProviderKind,
        model: str,
        api_key: str | None,
        base_url: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        spec = PROVIDER_SPECS[provider]
        self.provider = provider
        self.model = model
        self._api_key = api_key
        raw_base = base_url or spec.default_base_url
        if not raw_base:
            raise ModelError(
                ModelErrorKind.CONFIGURATION_ERROR, f"{provider.value} requires base_url"
            )
        self._base_url = _validate_base_url(raw_base)
        if spec.requires_api_key and not api_key:
            raise ModelError(ModelErrorKind.SECRET_MISSING, f"{provider.value} requires an API key")
        self._transport = transport

    def invoke(self, invocation: ModelInvocation) -> ModelResponse:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": invocation.system_prompt},
                {"role": "user", "content": invocation.user_prompt},
            ],
            "max_tokens": invocation.max_tokens,
            "temperature": invocation.temperature,
        }
        if invocation.json_mode and self.provider is ProviderKind.OPENAI:
            payload["response_format"] = {"type": "json_object"}
        data, latency_ms = _post_json(
            provider=self.provider,
            url=f"{self._base_url}/chat/completions",
            headers=headers,
            payload=payload,
            timeout_seconds=invocation.timeout_seconds,
            api_key=self._api_key,
            transport=self._transport,
        )
        choices = data.get("choices") or []
        first = choices[0] if choices else {}
        text = str((first.get("message") or {}).get("content") or "")
        usage = data.get("usage") or {}
        return ModelResponse(
            provider=self.provider,
            model=str(data.get("model") or self.model),
            text=text,
            latency_ms=latency_ms,
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            finish_reason=first.get("finish_reason"),
        )


class AnthropicAdapter:
    def __init__(
        self,
        *,
        model: str,
        api_key: str | None,
        base_url: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.provider = ProviderKind.ANTHROPIC
        self.model = model
        if not api_key:
            raise ModelError(ModelErrorKind.SECRET_MISSING, "anthropic requires an API key")
        self._api_key = api_key
        self._base_url = _validate_base_url(
            base_url or PROVIDER_SPECS[ProviderKind.ANTHROPIC].default_base_url or ""
        )
        self._transport = transport

    def invoke(self, invocation: ModelInvocation) -> ModelResponse:
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": self.model,
            "system": invocation.system_prompt,
            "messages": [{"role": "user", "content": invocation.user_prompt}],
            "max_tokens": invocation.max_tokens,
            "temperature": invocation.temperature,
        }
        data, latency_ms = _post_json(
            provider=self.provider,
            url=f"{self._base_url}/messages",
            headers=headers,
            payload=payload,
            timeout_seconds=invocation.timeout_seconds,
            api_key=self._api_key,
            transport=self._transport,
        )
        blocks = data.get("content") or []
        text = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict))
        usage = data.get("usage") or {}
        return ModelResponse(
            provider=self.provider,
            model=str(data.get("model") or self.model),
            text=text,
            latency_ms=latency_ms,
            prompt_tokens=usage.get("input_tokens"),
            completion_tokens=usage.get("output_tokens"),
            finish_reason=data.get("stop_reason"),
        )


class GeminiAdapter:
    def __init__(
        self,
        *,
        model: str,
        api_key: str | None,
        base_url: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.provider = ProviderKind.GEMINI
        self.model = model
        if not api_key:
            raise ModelError(ModelErrorKind.SECRET_MISSING, "gemini requires an API key")
        self._api_key = api_key
        self._base_url = _validate_base_url(
            base_url or PROVIDER_SPECS[ProviderKind.GEMINI].default_base_url or ""
        )
        self._transport = transport

    def invoke(self, invocation: ModelInvocation) -> ModelResponse:
        # API key is passed in the x-goog-api-key header, never in the query string.
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self._api_key,
        }
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": invocation.system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": invocation.user_prompt}]}],
            "generationConfig": {
                "maxOutputTokens": invocation.max_tokens,
                "temperature": invocation.temperature,
                **({"responseMimeType": "application/json"} if invocation.json_mode else {}),
            },
        }
        data, latency_ms = _post_json(
            provider=self.provider,
            url=f"{self._base_url}/models/{self.model}:generateContent",
            headers=headers,
            payload=payload,
            timeout_seconds=invocation.timeout_seconds,
            api_key=self._api_key,
            transport=self._transport,
        )
        candidates = data.get("candidates") or []
        first = candidates[0] if candidates else {}
        parts = ((first.get("content") or {}).get("parts")) or []
        text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        usage = data.get("usageMetadata") or {}
        return ModelResponse(
            provider=self.provider,
            model=self.model,
            text=text,
            latency_ms=latency_ms,
            prompt_tokens=usage.get("promptTokenCount"),
            completion_tokens=usage.get("candidatesTokenCount"),
            finish_reason=first.get("finishReason"),
        )


class AzureOpenAIAdapter:
    def __init__(
        self,
        *,
        model: str,
        api_key: str | None,
        base_url: str | None,
        api_version: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.provider = ProviderKind.AZURE_OPENAI
        self.model = model
        if not api_key:
            raise ModelError(ModelErrorKind.SECRET_MISSING, "azure_openai requires an API key")
        if not base_url:
            raise ModelError(ModelErrorKind.CONFIGURATION_ERROR, "azure_openai requires base_url")
        if not api_version:
            raise ModelError(
                ModelErrorKind.CONFIGURATION_ERROR, "azure_openai requires api_version"
            )
        self._api_key = api_key
        self._base_url = _validate_base_url(base_url)
        self._api_version = api_version
        self._transport = transport

    def invoke(self, invocation: ModelInvocation) -> ModelResponse:
        headers = {"Content-Type": "application/json", "api-key": self._api_key}
        payload = {
            "messages": [
                {"role": "system", "content": invocation.system_prompt},
                {"role": "user", "content": invocation.user_prompt},
            ],
            "max_tokens": invocation.max_tokens,
            "temperature": invocation.temperature,
        }
        url = (
            f"{self._base_url}/openai/deployments/{self.model}"
            f"/chat/completions?api-version={self._api_version}"
        )
        data, latency_ms = _post_json(
            provider=self.provider,
            url=url,
            headers=headers,
            payload=payload,
            timeout_seconds=invocation.timeout_seconds,
            api_key=self._api_key,
            transport=self._transport,
        )
        choices = data.get("choices") or []
        first = choices[0] if choices else {}
        text = str((first.get("message") or {}).get("content") or "")
        usage = data.get("usage") or {}
        return ModelResponse(
            provider=self.provider,
            model=self.model,
            text=text,
            latency_ms=latency_ms,
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            finish_reason=first.get("finish_reason"),
        )


class OllamaLocalAdapter:
    def __init__(
        self,
        *,
        model: str,
        base_url: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.provider = ProviderKind.OLLAMA
        self.model = model
        self._base_url = _validate_base_url(
            base_url or PROVIDER_SPECS[ProviderKind.OLLAMA].default_base_url or ""
        )
        self._transport = transport

    def invoke(self, invocation: ModelInvocation) -> ModelResponse:
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": invocation.system_prompt},
                {"role": "user", "content": invocation.user_prompt},
            ],
            "options": {
                "temperature": invocation.temperature,
                "num_predict": invocation.max_tokens,
                # Ask for a context window that fits prompt + output, so Ollama does not
                # silently truncate long prompts at its 2-4k default (rounded to 1k steps).
                "num_ctx": min(32768, max(4096, -(-(
                    (len(invocation.system_prompt) + len(invocation.user_prompt)) // 3
                    + invocation.max_tokens + 256) // 1024) * 1024)),
            },
        }
        if invocation.json_mode:
            payload["format"] = "json"
            # Reasoning models (e.g. qwen3.x) otherwise spend the output budget in a hidden
            # "thinking" field and return empty content. Private reasoning is never read.
            payload["think"] = False
        data, latency_ms = _post_json(
            provider=self.provider,
            url=f"{self._base_url}/api/chat",
            headers={"Content-Type": "application/json"},
            payload=payload,
            timeout_seconds=invocation.timeout_seconds,
            api_key=None,
            transport=self._transport,
        )
        msg = data.get("message") or {}
        return ModelResponse(
            provider=self.provider,
            model=str(data.get("model") or self.model),
            text=str(msg.get("content") or ""),
            latency_ms=latency_ms,
            prompt_tokens=data.get("prompt_eval_count"),
            completion_tokens=data.get("eval_count"),
            finish_reason="stop" if data.get("done") else None,
        )


def build_adapter(
    *,
    provider: ProviderKind,
    model: str,
    api_key: str | None = None,
    base_url: str | None = None,
    api_version: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> ModelAdapter:
    if provider is ProviderKind.MOCK:
        return MockModelProvider(model=model)
    if provider in (ProviderKind.OPENAI, ProviderKind.OPENAI_COMPATIBLE):
        return OpenAIAdapter(
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            transport=transport,
        )
    if provider is ProviderKind.ANTHROPIC:
        return AnthropicAdapter(
            model=model, api_key=api_key, base_url=base_url, transport=transport
        )
    if provider is ProviderKind.GEMINI:
        return GeminiAdapter(model=model, api_key=api_key, base_url=base_url, transport=transport)
    if provider is ProviderKind.AZURE_OPENAI:
        return AzureOpenAIAdapter(
            model=model,
            api_key=api_key,
            base_url=base_url,
            api_version=api_version,
            transport=transport,
        )
    if provider is ProviderKind.OLLAMA:
        return OllamaLocalAdapter(model=model, base_url=base_url, transport=transport)
    raise ModelError(ModelErrorKind.CONFIGURATION_ERROR, f"unsupported provider: {provider}")
