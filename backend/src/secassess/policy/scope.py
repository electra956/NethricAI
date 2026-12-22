"""Deterministic target parsing, scope matching and network-boundary checks.

Rules are conservative: anything ambiguous (credentials in URLs, encoded path
separators, dot segments, non-ASCII or numeric-obfuscated hosts) is rejected
rather than normalised. DNS-based protections (resolved-IP checks, rebinding)
are enforced at the egress proxy at connect time, not here.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from secassess.contracts.authorization import DenyReason
from secassess.contracts.engagement import EngagementScope, Environment, ScopeTarget

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*$")
_ENCODED_SEP = re.compile(r"%(2e|2f|5c|00)", re.IGNORECASE)
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")
_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata", "instance-data"})


class TargetError(ValueError):
    def __init__(self, reason: DenyReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class ParsedTarget:
    scheme: str
    host: str
    port: int
    path: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None


def parse_target(url: str) -> ParsedTarget:
    if not url or any(c.isspace() for c in url) or not url.isascii():
        raise TargetError(DenyReason.TARGET_INVALID, "empty, whitespace or non-ASCII target")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise TargetError(DenyReason.TARGET_INVALID, f"unparseable target: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise TargetError(DenyReason.TARGET_INVALID, "only http/https targets are supported")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise TargetError(DenyReason.TARGET_INVALID, "credentials in URL are not allowed")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise TargetError(DenyReason.TARGET_INVALID, "missing host")
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if not _HOST_RE.match(host):
            raise TargetError(DenyReason.TARGET_INVALID, "invalid host") from None
        last_label = host.rsplit(".", 1)[-1]
        if last_label.isdigit() or host.startswith("0x") or re.fullmatch(r"[0-9.x]+", host):
            raise TargetError(DenyReason.TARGET_INVALID, "numeric/obfuscated host") from None
    path = parts.path or "/"
    if "\\" in path or _ENCODED_SEP.search(path):
        raise TargetError(DenyReason.TARGET_INVALID, "encoded or backslash path separators")
    if any(seg in {".", ".."} for seg in path.split("/")):
        raise TargetError(DenyReason.TARGET_INVALID, "dot segments in path")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return ParsedTarget(scheme, host, effective_port, path, ip)


def _host_matches(rule: ScopeTarget, host: str) -> bool:
    return host == rule.host or (rule.include_subdomains and host.endswith("." + rule.host))


def host_matches(rule: ScopeTarget, host: str) -> bool:
    """Public host-only match, used to classify host-level inventory observations."""
    return _host_matches(rule, host)


def _path_matches(prefix: str, path: str) -> bool:
    if prefix == "/" or path == prefix:
        return True
    base = prefix if prefix.endswith("/") else prefix + "/"
    return path.startswith(base)


def matches(rule: ScopeTarget, t: ParsedTarget) -> bool:
    return (
        rule.scheme == t.scheme
        and rule.effective_port == t.port
        and _host_matches(rule, t.host)
        and _path_matches(rule.path_prefix, t.path)
    )


def check_scope(scope: EngagementScope, t: ParsedTarget) -> DenyReason | None:
    if any(matches(r, t) for r in scope.exclude):
        return DenyReason.TARGET_EXCLUDED
    if not any(matches(r, t) for r in scope.include):
        return DenyReason.TARGET_OUT_OF_SCOPE
    return None


def check_network_boundary(
    t: ParsedTarget, environment: Environment, lab_hosts: frozenset[str]
) -> DenyReason | None:
    if environment is Environment.ISOLATED_LAB:
        # Lab work may only touch explicitly declared lab hosts.
        return None if t.host in lab_hosts else DenyReason.NETWORK_BOUNDARY
    if t.host == "localhost" or t.host.endswith(_BLOCKED_HOST_SUFFIXES):
        return DenyReason.NETWORK_BOUNDARY
    if t.host in _METADATA_HOSTS:
        return DenyReason.NETWORK_BOUNDARY
    if t.ip is not None:
        ip = t.ip
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            return DenyReason.NETWORK_BOUNDARY
    return None
