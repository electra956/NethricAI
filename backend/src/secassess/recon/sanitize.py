"""Sanitizers applied to every untrusted URL, header and form before it is stored.

Minimal capture by construction: query *values*, URL credentials, fragments, cookie
values, request header values and form field values are dropped here, before any
pattern redaction runs. ``redact_text`` is still applied as defence in depth.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from secassess.security.redaction import REDACTED, redact_text

MAX_URL_LEN = 2048
MAX_HEADER_VALUE_LEN = 1024
OMITTED = "[omitted]"

# Response headers whose values are recorded (truncated, redacted). Everything else
# is recorded by name only. Cookie-bearing and credential headers are never valued.
VALUE_HEADERS = frozenset(
    {
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
        "content-type",
        "content-security-policy",
        "content-security-policy-report-only",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "x-xss-protection",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
        "cross-origin-embedder-policy",
        "cross-origin-resource-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "ratelimit-policy",
        "cache-control",
        "via",
        "x-cache",
        "x-cdn",
        "x-sucuri-id",
        "x-iinfo",
        "cf-ray",
        "x-amz-cf-id",
        "x-amzn-waf-action",
        "x-demo-waf",
    }
)
NEVER_VALUE_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token"}
)


@dataclass(frozen=True)
class SanitizedUrl:
    url: str
    had_userinfo: bool
    query_names: tuple[str, ...]


def sanitize_url(raw: str, base: str | None = None) -> SanitizedUrl | None:
    """Return a minimal URL (scheme, host, port, path, query *names*), or None."""
    if not raw or len(raw) > MAX_URL_LEN * 2 or not raw.isascii():
        return None
    try:
        joined = urljoin(base, raw) if base else raw
        parts = urlsplit(joined.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        return None
    had_userinfo = parts.username is not None or parts.password is not None
    host = parts.hostname.lower()
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    try:
        names = tuple(dict.fromkeys(k for k, _ in parse_qsl(parts.query, keep_blank_values=True)))
    except ValueError:
        names = ()
    query = "&".join(f"{n}=" for n in names)
    url = urlunsplit((scheme, netloc, parts.path or "/", query, ""))
    url = redact_text(url)[0]
    if len(url) > MAX_URL_LEN:
        return None
    return SanitizedUrl(url=url, had_userinfo=had_userinfo, query_names=names)


def describe_set_cookie(raw: str) -> str:
    """Cookie name plus attributes. The cookie value is never retained."""
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()[:100] or "?"
    flags: list[str] = []
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        k = key.strip().lower()
        if k in {"secure", "httponly", "partitioned"}:
            flags.append(key.strip())
        elif k == "samesite":
            flags.append(f"SameSite={val.strip()[:10]}")
        elif k in {"path", "domain"}:
            flags.append(f"{key.strip()}={val.strip()[:100]}")
        elif k in {"expires", "max-age"}:
            flags.append("persistent")
    return "; ".join([name, *dict.fromkeys(flags)])


def _sanitize_location(value: str) -> str:
    """Absolute or relative redirect target, minus credentials, fragment, query values."""
    loc = sanitize_url(value)
    if loc is not None:
        return loc.url
    if value.startswith("/") and not value.startswith("//"):
        rel = sanitize_url(value, base="http://relative.invalid")
        if rel is not None:
            return rel.url.removeprefix("http://relative.invalid")
    return OMITTED


def _clip(value: str) -> str:
    return redact_text(value[:MAX_HEADER_VALUE_LEN])[0]


def sanitize_response_headers(headers: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        name = str(raw_name).strip().lower()[:100]
        value = str(raw_value)
        if name == "set-cookie":
            out[name] = " | ".join(describe_set_cookie(v) for v in value.split("\n") if v.strip())
        elif name == "location":
            out[name] = _sanitize_location(value)
        elif name == "www-authenticate":
            out[name] = _clip(value.split(" ", 1)[0])  # scheme only, never params
        elif name in NEVER_VALUE_HEADERS:
            out[name] = REDACTED
        elif name in VALUE_HEADERS:
            out[name] = _clip(value)
        else:
            out[name] = OMITTED
    return dict(sorted(out.items()))


def request_header_names(headers: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted({str(h).strip().lower()[:100] for h in headers}))


def clean_text(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    text = " ".join(value.split())[:limit]
    return redact_text(text)[0] or None
