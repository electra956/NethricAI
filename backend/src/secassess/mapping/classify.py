"""Deterministic, rule-based feature classification (an *inference*, never a fact).

Every result carries the classifier id, a human-readable rationale and a confidence, and
is recorded in the graph with ``basis="inferred"``. Analysts can override any result.
Form signals (autocomplete hints, password/file fields) outrank path tokens, which outrank
API shape, which outranks the fallback.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from secassess.contracts.common import Confidence
from secassess.contracts.mapping import FeatureType

CLASSIFIER_ID = "rule:feature-classifier@1.0.0"

_SPLIT = re.compile(r"[/\-_.]+")
_VERSION = re.compile(r"^v\d+$")
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
               ".map", ".txt", ".xml")

# Ordered: the first matching rule wins. Authentication-specific rules come first so that
# e.g. /api/v1/auth/login is classified as login rather than generic API.
_TOKEN_RULES: tuple[tuple[FeatureType, frozenset[str]], ...] = (
    (FeatureType.LOGOUT, frozenset({"logout", "signout", "logoff"})),
    (FeatureType.MFA, frozenset({"mfa", "2fa", "otp", "totp", "twofactor", "verify"})),
    (FeatureType.LOGIN, frozenset({"login", "signin", "logon", "authenticate"})),
    (FeatureType.PASSWORD_RESET, frozenset({"forgot", "reset", "recover", "recovery"})),
    (FeatureType.REGISTRATION, frozenset({"register", "registration", "signup", "join"})),
    (FeatureType.ADMIN, frozenset({"admin", "administrator", "administration", "backoffice"})),
)
_LATE_TOKEN_RULES: tuple[tuple[FeatureType, frozenset[str]], ...] = (
    (FeatureType.PRIVACY, frozenset({"privacy", "consent", "gdpr", "export", "erasure",
                                     "deletion", "dsar"})),
    (FeatureType.BUSINESS_WORKFLOW, frozenset({"checkout", "cart", "order", "orders", "payment",
                                               "payments", "pay", "transfer", "transfers",
                                               "invoice", "invoices", "billing", "subscribe",
                                               "booking", "refund", "refunds"})),
    (FeatureType.USER_PROFILE, frozenset({"profile", "account", "accounts", "settings", "me",
                                          "whoami", "user", "users", "preferences"})),
    (FeatureType.FILE_UPLOAD, frozenset({"upload", "uploads", "attachment", "attachments"})),
    (FeatureType.SEARCH, frozenset({"search", "find", "lookup"})),
    (FeatureType.DASHBOARD, frozenset({"dashboard", "overview", "home"})),
    (FeatureType.CONTENT, frozenset({"docs", "doc", "help", "about", "faq", "terms", "blog",
                                     "news", "static", "assets", "public", "robots", "sitemap"})),
)
_API_PREFIXES = frozenset({"api", "rest", "graphql", "rpc", "odata"})


@dataclass(frozen=True)
class FormField:
    name: str
    type: str
    autocomplete: str


@dataclass(frozen=True)
class Classification:
    feature_type: FeatureType
    resource: str | None  # sub-grouping (e.g. API resource "items"), None for singletons
    rationale: str
    confidence: Confidence


def tokens(path: str) -> list[str]:
    return [t for t in _SPLIT.split(path.lower()) if t]


def _api_resource(toks: Sequence[str]) -> str | None:
    rest = [t for t in toks if t not in _API_PREFIXES and not _VERSION.match(t)
            and t != "{id}" and not t.isdigit()]
    return rest[0] if rest else None


def is_api_path(path: str) -> bool:
    toks = tokens(path)
    return bool(toks) and (
        toks[0] in _API_PREFIXES or "graphql" in toks or any(_VERSION.match(t) for t in toks[:2])
    )


def classify_form(path: str, fields: Sequence[FormField]) -> Classification | None:
    toks = set(tokens(path))
    ac = {f.autocomplete.lower() for f in fields}
    types = {f.type.lower() for f in fields}
    names = {f.name.lower() for f in fields}
    if "one-time-code" in ac or (names & {"otp", "totp", "mfa_code", "code"} and toks & {
        "mfa", "2fa", "otp", "verify", "totp"
    }):
        return Classification(FeatureType.MFA, None,
                              "form has a one-time-code field", Confidence.HIGH)
    if "current-password" in ac and "new-password" not in ac:
        return Classification(FeatureType.LOGIN, None,
                              "form asks for the current password only", Confidence.HIGH)
    if "new-password" in ac:
        if toks & {"forgot", "reset", "recover", "recovery"}:
            return Classification(FeatureType.PASSWORD_RESET, None,
                                  "new-password form on a reset path", Confidence.HIGH)
        if toks & {"register", "registration", "signup", "join"}:
            return Classification(FeatureType.REGISTRATION, None,
                                  "new-password form on a sign-up path", Confidence.HIGH)
        return Classification(FeatureType.USER_PROFILE, None,
                              "new-password form outside reset/sign-up (password change)",
                              Confidence.MEDIUM)
    if "file" in types:
        return Classification(FeatureType.FILE_UPLOAD, None, "form has a file field",
                              Confidence.HIGH)
    if "password" in types and names & {"username", "user", "email", "login"}:
        return Classification(FeatureType.LOGIN, None,
                              "form has username/email and password fields", Confidence.MEDIUM)
    return None


def classify_path(
    path: str, *, title: str | None = None, content_type: str | None = None
) -> Classification:
    toks = tokens(path)
    tset = set(toks)
    for ftype, words in _TOKEN_RULES:
        hit = tset & words
        if hit:
            return Classification(ftype, None, f"path token '{sorted(hit)[0]}'",
                                  Confidence.MEDIUM)
    if is_api_path(path):
        return Classification(FeatureType.API, _api_resource(toks), "API-shaped path",
                              Confidence.MEDIUM)
    for ftype, words in _LATE_TOKEN_RULES:
        hit = tset & words
        if hit:
            return Classification(ftype, None, f"path token '{sorted(hit)[0]}'",
                                  Confidence.MEDIUM)
    if (content_type or "").startswith("application/json"):
        return Classification(FeatureType.API, _api_resource(toks), "JSON response",
                              Confidence.LOW)
    if path.lower().endswith(_STATIC_EXT):
        return Classification(FeatureType.CONTENT, None, "static asset", Confidence.MEDIUM)
    if path in {"", "/"}:
        return Classification(FeatureType.CONTENT, None, "site root", Confidence.LOW)
    if title:
        ttoks = set(tokens(title.replace(" ", "/")))
        for ftype, words in (*_TOKEN_RULES, *_LATE_TOKEN_RULES):
            hit = ttoks & words
            if hit:
                return Classification(ftype, None, f"page title word '{sorted(hit)[0]}'",
                                      Confidence.LOW)
    return Classification(FeatureType.OTHER, None, "no classification rule matched",
                          Confidence.LOW)


def feature_key(c: Classification) -> str:
    return f"{c.feature_type.value}:{c.resource}" if c.resource else c.feature_type.value


FEATURE_LABELS: dict[FeatureType, str] = {
    FeatureType.LOGIN: "Login",
    FeatureType.MFA: "Multi-factor authentication",
    FeatureType.LOGOUT: "Logout",
    FeatureType.REGISTRATION: "Registration",
    FeatureType.PASSWORD_RESET: "Password reset",
    FeatureType.USER_PROFILE: "User profile",
    FeatureType.ADMIN: "Administration",
    FeatureType.API: "API",
    FeatureType.SEARCH: "Search",
    FeatureType.PRIVACY: "Privacy & personal data",
    FeatureType.BUSINESS_WORKFLOW: "Business workflow",
    FeatureType.FILE_UPLOAD: "File upload",
    FeatureType.DASHBOARD: "Dashboard",
    FeatureType.CONTENT: "Content & static assets",
    FeatureType.OTHER: "Unclassified",
}


def feature_label(ftype: FeatureType, resource: str | None) -> str:
    base = FEATURE_LABELS[ftype]
    return f"{base} · {resource}" if resource else base
