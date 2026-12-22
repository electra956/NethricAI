"""Scope matching and network boundary: bypass attempts must be denied."""

from __future__ import annotations

import pytest

from secassess.contracts import (
    DenyReason,
    EngagementScope,
    Environment,
    ScopeTarget,
    TargetKind,
)
from secassess.policy.scope import (
    TargetError,
    check_network_boundary,
    check_scope,
    parse_target,
)

SCOPE = EngagementScope(
    include=(
        ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="https", host="app.example.com"),
        ScopeTarget(kind=TargetKind.API_BASE, scheme="https", host="api.example.com",
                    path_prefix="/v1"),
        ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="https", host="example.org",
                    include_subdomains=True),
    ),
    exclude=(
        ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="https", host="app.example.com",
                    path_prefix="/admin"),
    ),
)


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/",
        "https://app.example.com/login?next=/x",
        "https://APP.example.com./a",
        "https://app.example.com:443/a",
        "https://api.example.com/v1",
        "https://api.example.com/v1/users",
        "https://www.example.org/",
        "https://example.org/",
    ],
)
def test_in_scope(url: str) -> None:
    assert check_scope(SCOPE, parse_target(url)) is None


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://app.example.com/", DenyReason.TARGET_OUT_OF_SCOPE),  # scheme
        ("https://app.example.com:8443/", DenyReason.TARGET_OUT_OF_SCOPE),  # port
        ("https://sub.app.example.com/", DenyReason.TARGET_OUT_OF_SCOPE),  # no subdomains
        ("https://app.example.com.evil.net/", DenyReason.TARGET_OUT_OF_SCOPE),  # suffix trick
        ("https://evilexample.org/", DenyReason.TARGET_OUT_OF_SCOPE),  # not a subdomain
        ("https://api.example.com/v1x", DenyReason.TARGET_OUT_OF_SCOPE),  # prefix boundary
        ("https://api.example.com/", DenyReason.TARGET_OUT_OF_SCOPE),
        ("https://app.example.com/admin", DenyReason.TARGET_EXCLUDED),
        ("https://app.example.com/admin/users", DenyReason.TARGET_EXCLUDED),
    ],
)
def test_scope_denials(url: str, reason: DenyReason) -> None:
    assert check_scope(SCOPE, parse_target(url)) is reason


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://app.example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pw@app.example.com/",
        "https://app.example.com@evil.net/",
        "https://app.example.com/v1/../admin",
        "https://app.example.com/./admin",
        "https://app.example.com/%2e%2e/admin",
        "https://app.example.com/a%2fadmin",
        "https://app.example.com/a\\admin",
        "https://app.example.com/ admin",
        "https://\u0430pp.example.com/",  # Cyrillic homoglyph
        "https://2130706433/",  # decimal IP
        "https://0x7f000001/",
        "https://127.1/",
        "https://app.example.com:99999/",
        "https:///nohost",
    ],
)
def test_invalid_targets_rejected(url: str) -> None:
    with pytest.raises(TargetError):
        parse_target(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/",
        "http://foo.localhost/",
        "http://printer.local/",
        "http://db.internal/",
        "http://127.0.0.1/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fd00::1]/",
        "http://224.0.0.1/",
    ],
)
def test_production_network_boundary(url: str) -> None:
    t = parse_target(url)
    assert check_network_boundary(t, Environment.PRODUCTION, frozenset()) is (
        DenyReason.NETWORK_BOUNDARY
    )


def test_public_ip_passes_network_boundary() -> None:
    t = parse_target("https://93.184.216.34/")
    assert check_network_boundary(t, Environment.PRODUCTION, frozenset()) is None


def test_lab_only_reaches_declared_lab_hosts() -> None:
    lab = frozenset({"juice.lab"})
    assert check_network_boundary(parse_target("http://juice.lab/"), Environment.ISOLATED_LAB,
                                  lab) is None
    assert check_network_boundary(parse_target("https://app.example.com/"),
                                  Environment.ISOLATED_LAB, lab) is DenyReason.NETWORK_BOUNDARY
