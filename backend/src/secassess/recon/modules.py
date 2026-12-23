"""Selectable recon inventory modules.

Every module is a pure function from untrusted records to observation *drafts*. No
module performs DNS lookups, port probes, HTTP requests or any other network activity:
active arbitrary-target scanners are deliberately absent. Scope is classified later,
by the recorder, against the pinned engagement.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

from secassess.contracts.common import Confidence
from secassess.contracts.recon import AttrValue, ReconModule

from .records import (
    DomainRecord,
    EndpointRecord,
    FormRecord,
    HttpRecord,
    InventoryRecord,
    ScriptRecord,
    ServiceRecord,
)
from .sanitize import OMITTED, clean_text, sanitize_url

StopCheck = Callable[[], bool]
MAX_JS_REFS_PER_SCRIPT = 500

L_UNVERIFIED = "Imported or captured record; not independently verified by this system."
L_NO_NETWORK = "No DNS resolution, port probe or request was made to produce this observation."
L_SNAPSHOT = "Single response snapshot; content may vary by session, role, time or client."
L_NOT_VULN = "An observation, not a finding: it does not establish a vulnerability or impact."
L_BANNER = "Banner/name-derived; banners can be absent, generic or deliberately misleading."
L_STATIC_JS = "Static string extraction from script source; may be dead code or unreachable."
L_JS_RELATIVE = "Relative reference resolved against the script origin as an assumption."
L_INDICATOR = "Indicator-based; presence or absence of a protective control is not confirmed."
L_RESPECT = "Protective controls are respected: nothing retries around or evades them."


@dataclass(frozen=True)
class ScopeSubject:
    kind: Literal["url", "host", "service"]
    value: str  # url, or host
    port: int | None = None
    service: str | None = None
    had_userinfo: bool = False


@dataclass(frozen=True)
class ObservationDraft:
    module: ReconModule
    kind: str
    subject: str
    scope_subject: ScopeSubject
    confidence: Confidence
    limitations: tuple[str, ...]
    attributes: dict[str, AttrValue] = field(default_factory=dict)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _path_url(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


def _url_subject(url: str, had_userinfo: bool = False) -> ScopeSubject:
    return ScopeSubject("url", url, had_userinfo=had_userinfo)


def _record_url(rec: InventoryRecord) -> str | None:
    if isinstance(rec, HttpRecord | EndpointRecord | ScriptRecord):
        return rec.url
    if isinstance(rec, FormRecord):
        return rec.form.page_url
    return None


# ------------------------------------------------------------------ domain/subdomain
def domain_inventory(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if isinstance(rec, DomainRecord):
            host, derived = rec.name.strip().lower().rstrip("."), "domain_record"
        elif (raw := _record_url(rec)) and (s := sanitize_url(raw)):
            host, derived = (urlsplit(s.url).hostname or ""), f"{rec.type}_record"
        else:
            continue
        if not host:
            continue
        out.append(
            ObservationDraft(
                module=ReconModule.DOMAIN_INVENTORY,
                kind="host",
                subject=host,
                scope_subject=ScopeSubject("host", host),
                confidence=Confidence.MEDIUM,
                limitations=(L_UNVERIFIED, L_NO_NETWORK),
                attributes={"host": host, "derived_from": derived},
            )
        )
    return out


# ---------------------------------------------------------------------- service/port
def service_inventory(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if not isinstance(rec, ServiceRecord):
            continue
        host = rec.host.strip().lower().rstrip(".")
        service = (rec.service or "").lower() or None
        out.append(
            ObservationDraft(
                module=ReconModule.SERVICE_INVENTORY,
                kind="service",
                subject=f"{host}:{rec.port}/{rec.protocol}",
                scope_subject=ScopeSubject("service", host, port=rec.port, service=service),
                confidence=Confidence.MEDIUM,
                limitations=(
                    L_UNVERIFIED,
                    "Port state is as reported by the import; no scanning was performed.",
                ),
                attributes={
                    "host": host,
                    "port": rec.port,
                    "protocol": rec.protocol,
                    "service": service,
                },
            )
        )
    return out


# --------------------------------------------------------------------- HTTP metadata
def http_metadata(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if not isinstance(rec, HttpRecord) or not (s := sanitize_url(rec.url)):
            continue
        out.append(
            ObservationDraft(
                module=ReconModule.HTTP_METADATA,
                kind="http_response",
                subject=f"{rec.method} {s.url}",
                scope_subject=_url_subject(s.url, s.had_userinfo),
                confidence=Confidence.MEDIUM,
                limitations=(L_SNAPSHOT, L_UNVERIFIED),
                attributes={
                    "url": s.url,
                    "method": rec.method,
                    "status": rec.status,
                    "content_type": rec.headers.get("content-type"),
                    "title": clean_text(rec.title, 300),
                    "resource_type": rec.resource_type,
                    "header_names": tuple(sorted(rec.headers)),
                },
            )
        )
    return out


# ------------------------------------------------ technology + security header observations
_TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
_COOKIE_TECH = {
    "jsessionid": "java-servlet",
    "phpsessid": "php",
    "asp.net_sessionid": "asp.net",
    "laravel_session": "laravel",
    "connect.sid": "express",
    "ci_session": "codeigniter",
}
_DOC_TYPES = {"document", "", "other"}


def _cookie_parts(desc: str) -> tuple[str, set[str]]:
    bits = [b.strip() for b in desc.split(";")]
    return bits[0], {b.lower() for b in bits[1:]}


def technology_headers(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if not isinstance(rec, HttpRecord) or rec.status is None:
            continue
        if not (s := sanitize_url(rec.url)):
            continue
        origin, page = _origin(s.url), _path_url(s.url)
        h = rec.headers
        scope = _url_subject(s.url, s.had_userinfo)
        for name in _TECH_HEADERS:
            value = h.get(name)
            if value and value != OMITTED:
                out.append(
                    ObservationDraft(
                        module=ReconModule.TECHNOLOGY_HEADERS,
                        kind="technology",
                        subject=f"{origin} {name}={value}",
                        scope_subject=scope,
                        confidence=Confidence.LOW,
                        limitations=(L_BANNER, L_NOT_VULN),
                        attributes={"origin": origin, "indicator": name, "value": value},
                    )
                )
        for cookie in (h.get("set-cookie") or "").split(" | "):
            if not cookie.strip():
                continue
            cname, flags = _cookie_parts(cookie)
            if (tech := _COOKIE_TECH.get(cname.lower())) is not None:
                out.append(
                    ObservationDraft(
                        module=ReconModule.TECHNOLOGY_HEADERS,
                        kind="technology",
                        subject=f"{origin} cookie-name={cname}",
                        scope_subject=scope,
                        confidence=Confidence.LOW,
                        limitations=(L_BANNER, L_NOT_VULN),
                        attributes={"origin": origin, "indicator": "cookie_name", "value": tech},
                    )
                )
            samesite = next((f for f in flags if f.startswith("samesite=")), None)
            out.append(
                ObservationDraft(
                    module=ReconModule.TECHNOLOGY_HEADERS,
                    kind="cookie_attributes",
                    subject=f"{origin} cookie {cname}",
                    scope_subject=scope,
                    confidence=Confidence.MEDIUM,
                    limitations=(L_SNAPSHOT, L_NOT_VULN, "Cookie value was not captured."),
                    attributes={
                        "origin": origin,
                        "cookie_name": cname,
                        "secure": "secure" in flags,
                        "httponly": "httponly" in flags,
                        "samesite": samesite.split("=", 1)[1] if samesite else None,
                    },
                )
            )
        if rec.resource_type not in _DOC_TYPES:
            continue
        csp = h.get("content-security-policy", "")
        checks: dict[str, tuple[str, str | None]] = {
            "content-security-policy": (
                "present" if csp else (
                    "report_only" if h.get("content-security-policy-report-only") else "missing"
                ),
                csp or None,
            ),
            "x-frame-options": (
                "present" if h.get("x-frame-options") or "frame-ancestors" in csp else "missing",
                h.get("x-frame-options"),
            ),
            "x-content-type-options": (
                "present"
                if h.get("x-content-type-options", "").lower() == "nosniff"
                else ("weak" if h.get("x-content-type-options") else "missing"),
                h.get("x-content-type-options"),
            ),
            "referrer-policy": (
                "present" if h.get("referrer-policy") else "missing",
                h.get("referrer-policy"),
            ),
            "permissions-policy": (
                "present" if h.get("permissions-policy") else "missing",
                h.get("permissions-policy"),
            ),
        }
        if s.url.startswith("https://"):
            checks["strict-transport-security"] = (
                "present" if h.get("strict-transport-security") else "missing",
                h.get("strict-transport-security"),
            )
        for header, (state, value) in checks.items():
            out.append(
                ObservationDraft(
                    module=ReconModule.TECHNOLOGY_HEADERS,
                    kind="security_header",
                    subject=f"{page} {header}",
                    scope_subject=scope,
                    confidence=Confidence.MEDIUM,
                    limitations=(L_SNAPSHOT, L_NOT_VULN),
                    attributes={"page": page, "header": header, "state": state, "value": value},
                )
            )
        acao = h.get("access-control-allow-origin")
        if acao:
            out.append(
                ObservationDraft(
                    module=ReconModule.TECHNOLOGY_HEADERS,
                    kind="cors_header",
                    subject=f"{page} access-control-allow-origin",
                    scope_subject=scope,
                    confidence=Confidence.MEDIUM,
                    limitations=(L_SNAPSHOT, L_NOT_VULN),
                    attributes={
                        "page": page,
                        "allow_origin": acao,
                        "allow_credentials": h.get("access-control-allow-credentials"),
                    },
                )
            )
    return out


# ------------------------------------------------------------------ content/endpoint
def content_endpoints(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if isinstance(rec, FormRecord):
            form = rec.form
            action = sanitize_url(form.action or form.page_url, base=form.page_url)
            if not action:
                continue
            method = form.method.upper()
            out.append(
                ObservationDraft(
                    module=ReconModule.CONTENT_ENDPOINTS,
                    kind="form",
                    subject=f"{method} {action.url}",
                    scope_subject=_url_subject(action.url, action.had_userinfo),
                    confidence=Confidence.MEDIUM,
                    limitations=(
                        "Form schema only: field values were never captured.",
                        L_NOT_VULN,
                    ),
                    attributes={
                        "url": action.url,
                        "method": method,
                        "page_url": form.page_url,
                        "field_names": tuple(f.name for f in form.fields),
                        "field_types": tuple(f.type for f in form.fields),
                        "has_password_field": any(f.type == "password" for f in form.fields),
                        "field_autocomplete": tuple(f.autocomplete or "" for f in form.fields),
                        "field_required": tuple("1" if f.required else "0" for f in form.fields),
                    },
                )
            )
            continue
        src: str
        if isinstance(rec, EndpointRecord | HttpRecord):
            method, src = rec.method, rec.type
        elif isinstance(rec, ScriptRecord):
            method, src = "GET", "script"
        else:
            continue
        if not (s := sanitize_url(rec.url)):
            continue
        attrs: dict[str, AttrValue] = {
            "url": s.url,
            "method": method,
            "source_record": src,
            "query_names": s.query_names,
        }
        if isinstance(rec, EndpointRecord) and rec.note:
            attrs["note"] = clean_text(rec.note, 300)
        out.append(
            ObservationDraft(
                module=ReconModule.CONTENT_ENDPOINTS,
                kind="endpoint",
                subject=f"{method} {s.url}",
                scope_subject=_url_subject(s.url, s.had_userinfo),
                confidence=Confidence.MEDIUM,
                limitations=(
                    "Reachability, authorization requirements and behaviour not verified.",
                    L_UNVERIFIED,
                ),
                attributes=attrs,
            )
        )
    return out


# ---------------------------------------------------------- JavaScript/API references
_JS_STRING = re.compile(r"""["'`]((?:https?://|/)[^"'`\s<>{}\\]{1,300})["'`]""")
_API_HINT = re.compile(r"(/api\b|/v\d+/|graphql|/rest/|/rpc\b|\.json\b|/ws\b)", re.IGNORECASE)


def js_api_references(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if not isinstance(rec, ScriptRecord) or not (script := sanitize_url(rec.url)):
            continue
        seen: set[str] = set()
        for m in _JS_STRING.finditer(rec.content):
            raw = m.group(1)
            absolute = raw.startswith(("http://", "https://"))
            if not absolute and (raw.startswith("//") or not _API_HINT.search(raw)):
                continue
            ref = sanitize_url(raw, base=None if absolute else _origin(script.url))
            if ref is None or ref.url in seen:
                continue
            seen.add(ref.url)
            lims = [L_STATIC_JS, "Not requested or validated by this system."]
            if not absolute:
                lims.append(L_JS_RELATIVE)
            out.append(
                ObservationDraft(
                    module=ReconModule.JS_API_REFERENCES,
                    kind="js_reference",
                    subject=ref.url,
                    scope_subject=_url_subject(ref.url, ref.had_userinfo),
                    confidence=Confidence.LOW,
                    limitations=tuple(lims),
                    attributes={
                        "url": ref.url,
                        "script_url": script.url,
                        "resolution": "absolute" if absolute else "relative_to_script_origin",
                    },
                )
            )
            if len(seen) >= MAX_JS_REFS_PER_SCRIPT:
                break
    return out


# ------------------------------------------------- observed WAF / rate-limit indicators
_EDGE_HEADERS = ("cf-ray", "x-sucuri-id", "x-iinfo", "x-amzn-waf-action", "x-cdn", "x-demo-waf")
_EDGE_SERVERS = ("cloudflare", "akamaighost", "sucuri", "imperva", "awselb")
_RATE_HEADERS = (
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "ratelimit-limit",
    "ratelimit-policy",
    "retry-after",
)


def edge_indicators(headers: dict[str, str]) -> tuple[str, ...]:
    found = [h for h in _EDGE_HEADERS if h in headers]
    server = headers.get("server", "").lower()
    found += [f"server:{s}" for s in _EDGE_SERVERS if s in server]
    return tuple(found)


def is_block_response(status: int | None, headers: dict[str, str]) -> bool:
    if headers.get("x-demo-waf", "").lower() == "block":
        return True
    return status in {403, 406, 503} and bool(edge_indicators(headers))


def protective_controls(records: Iterable[InventoryRecord]) -> list[ObservationDraft]:
    out: list[ObservationDraft] = []
    for rec in records:
        if not isinstance(rec, HttpRecord) or not (s := sanitize_url(rec.url)):
            continue
        origin, h = _origin(s.url), rec.headers
        scope = _url_subject(s.url, s.had_userinfo)
        base_lims = (L_INDICATOR, L_RESPECT)
        rate = tuple(x for x in _RATE_HEADERS if x in h)
        if rec.status == 429 or rate:
            out.append(
                ObservationDraft(
                    module=ReconModule.PROTECTIVE_CONTROLS,
                    kind="rate_limit",
                    subject=f"{origin} rate_limit",
                    scope_subject=scope,
                    confidence=Confidence.MEDIUM if rec.status == 429 else Confidence.LOW,
                    limitations=base_lims,
                    attributes={
                        "origin": origin,
                        "status": rec.status,
                        "indicators": rate,
                        "retry_after": h.get("retry-after"),
                        "url": s.url,
                    },
                )
            )
        edges = edge_indicators(h)
        if edges:
            out.append(
                ObservationDraft(
                    module=ReconModule.PROTECTIVE_CONTROLS,
                    kind="edge_protection",
                    subject=f"{origin} edge_protection",
                    scope_subject=scope,
                    confidence=Confidence.LOW,
                    limitations=base_lims,
                    attributes={"origin": origin, "indicators": edges},
                )
            )
        if is_block_response(rec.status, h):
            out.append(
                ObservationDraft(
                    module=ReconModule.PROTECTIVE_CONTROLS,
                    kind="blocked_response",
                    subject=f"{rec.method} {s.url} blocked",
                    scope_subject=scope,
                    confidence=Confidence.MEDIUM,
                    limitations=base_lims,
                    attributes={
                        "origin": origin,
                        "url": s.url,
                        "status": rec.status,
                        "indicators": edges,
                    },
                )
            )
    return out


MODULES: dict[ReconModule, Callable[[Iterable[InventoryRecord]], list[ObservationDraft]]] = {
    ReconModule.DOMAIN_INVENTORY: domain_inventory,
    ReconModule.SERVICE_INVENTORY: service_inventory,
    ReconModule.HTTP_METADATA: http_metadata,
    ReconModule.TECHNOLOGY_HEADERS: technology_headers,
    ReconModule.CONTENT_ENDPOINTS: content_endpoints,
    ReconModule.JS_API_REFERENCES: js_api_references,
    ReconModule.PROTECTIVE_CONTROLS: protective_controls,
}

MODULE_DESCRIPTIONS: dict[ReconModule, str] = {
    ReconModule.DOMAIN_INVENTORY: "Hosts and subdomains from imported lists and observed URLs.",
    ReconModule.SERVICE_INVENTORY: "Host/port/service records from inventory exports (no scan).",
    ReconModule.HTTP_METADATA: "Status, content type, title and header names of responses.",
    ReconModule.TECHNOLOGY_HEADERS: "Technology banners, cookie attributes, security headers.",
    ReconModule.CONTENT_ENDPOINTS: "Endpoints and form schemas (never field values).",
    ReconModule.JS_API_REFERENCES: "API/URL string references found statically in JavaScript.",
    ReconModule.PROTECTIVE_CONTROLS: "Observed rate-limit, WAF/edge and blocked-response signs.",
}


def run_modules(
    records: list[InventoryRecord], modules: frozenset[ReconModule], should_stop: StopCheck
) -> list[ObservationDraft]:
    drafts: list[ObservationDraft] = []
    for module in ReconModule:  # fixed order: deterministic output
        if module not in modules:
            continue
        if should_stop():
            break
        drafts.extend(MODULES[module](records))
    return drafts
