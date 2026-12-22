"""Classify an observation's subject against the pinned engagement scope.

Uses the same deterministic parser and boundary rules as the policy service. The
result is a *label on an observation*; it never grants authorization.
"""

from __future__ import annotations

from secassess.contracts.engagement import ApprovedEngagement
from secassess.contracts.recon import ScopeStatus
from secassess.policy.scope import (
    TargetError,
    check_network_boundary,
    check_scope,
    host_matches,
    parse_target,
)

from .modules import ScopeSubject

_HTTP_SERVICES = {"http": "http", "https": "https", "http-alt": "http", "https-alt": "https"}
_HTTP_PORTS = {80: "http", 443: "https", 8080: "http", 8443: "https"}


def classify_url(url: str, eng: ApprovedEngagement) -> tuple[ScopeStatus, str | None]:
    try:
        t = parse_target(url)
    except TargetError as exc:
        return ScopeStatus.INVALID, exc.reason.value
    if (b := check_network_boundary(t, eng.environment, eng.scope.lab_hosts)) is not None:
        return ScopeStatus.BOUNDARY_DENIED, b.value
    if (r := check_scope(eng.scope, t)) is not None:
        status = ScopeStatus.EXCLUDED if r.value == "target_excluded" else ScopeStatus.OUT_OF_SCOPE
        return status, r.value
    return ScopeStatus.IN_SCOPE, None


def classify_host(host: str, eng: ApprovedEngagement) -> tuple[ScopeStatus, str | None]:
    try:
        t = parse_target(f"https://{host}/")
    except TargetError as exc:
        return ScopeStatus.INVALID, exc.reason.value
    if (b := check_network_boundary(t, eng.environment, eng.scope.lab_hosts)) is not None:
        return ScopeStatus.BOUNDARY_DENIED, b.value
    if any(r.path_prefix == "/" and host_matches(r, t.host) for r in eng.scope.exclude):
        return ScopeStatus.EXCLUDED, "host_excluded"
    if any(host_matches(r, t.host) for r in eng.scope.include):
        return ScopeStatus.IN_SCOPE, "host_level_match"
    return ScopeStatus.OUT_OF_SCOPE, "target_out_of_scope"


def classify(subject: ScopeSubject, eng: ApprovedEngagement) -> tuple[ScopeStatus, str | None]:
    if subject.had_userinfo:
        return ScopeStatus.INVALID, "credentials_in_url"
    if subject.kind == "url":
        return classify_url(subject.value, eng)
    if subject.kind == "host":
        return classify_host(subject.value, eng)
    scheme = _HTTP_SERVICES.get(subject.service or "") or _HTTP_PORTS.get(subject.port or 0)
    if scheme is not None and subject.port is not None:
        return classify_url(f"{scheme}://{subject.value}:{subject.port}/", eng)
    status, reason = classify_host(subject.value, eng)
    if status is ScopeStatus.IN_SCOPE:
        return ScopeStatus.INDETERMINATE, "non_http_service"
    return status, reason
