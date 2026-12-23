"""HTTP embedding adapters (OpenAI-compatible and Ollama).

Kept in ``secassess.models`` because this is the only package allowed to import httpx
(ADR-012). Keys come from the vault as plain strings at construction and are sent only in
headers; errors are redacted. An adapter is *external* unless its endpoint is loopback.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from urllib.parse import urlsplit

import httpx

from secassess.security.egress import require_external_allowed
from secassess.security.redaction import redact_text

TIMEOUT = httpx.Timeout(30.0, connect=5.0)
MAX_BATCH = 64


class EmbeddingError(RuntimeError):
    pass


def _is_loopback(base_url: str) -> bool:
    host = (urlsplit(base_url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class HttpEmbeddingAdapter:
    def __init__(
        self,
        *,
        provider: str,  # "openai_compatible" | "ollama"
        base_url: str,
        model: str,
        api_key: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if provider not in {"openai_compatible", "ollama"}:
            raise ValueError("unsupported embedding provider")
        if urlsplit(base_url).scheme not in {"http", "https"}:
            raise ValueError("base_url must be http(s)")
        require_external_allowed(base_url, "embedding service")
        self._provider = provider
        self._base = base_url.rstrip("/")
        self._model = model
        self._key = api_key
        self._client = httpx.Client(timeout=TIMEOUT, transport=transport, follow_redirects=False)

    @property
    def model_id(self) -> str:
        return f"{self._provider}:{self._model}"

    @property
    def external(self) -> bool:
        return not _is_loopback(self._base)

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), MAX_BATCH):
            out.extend(self._batch(list(texts[i:i + MAX_BATCH])))
        return out

    def _batch(self, texts: list[str]) -> list[list[float]]:
        headers = {"Content-Type": "application/json"}
        if self._key:
            headers["Authorization"] = f"Bearer {self._key}"
        if self._provider == "ollama":
            url, body = f"{self._base}/api/embed", {"model": self._model, "input": texts}
        else:
            url, body = f"{self._base}/v1/embeddings", {"model": self._model, "input": texts}
        try:
            resp = self._client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise EmbeddingError(redact_text(f"embedding request failed: {exc}")[0]) from None
        try:
            if self._provider == "ollama":
                vectors = [list(map(float, v)) for v in data["embeddings"]]
            else:
                rows = sorted(data["data"], key=lambda r: r["index"])
                vectors = [list(map(float, r["embedding"])) for r in rows]
        except (KeyError, TypeError, ValueError):
            raise EmbeddingError("unexpected embedding response shape") from None
        if len(vectors) != len(texts):
            raise EmbeddingError("embedding count mismatch")
        return vectors
