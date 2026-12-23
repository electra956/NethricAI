"""Typed specialist review agents (deterministic, tool-less).

Each agent receives a ``ReviewPacket`` — approved, integrity-checked evidence (in-scope
observations), the relevant feature identifiers, expected secure behaviour from the
catalog, reviewed skill references, cited knowledge and pre-computed *observed* impact —
and returns a raw result validated against ``RawResult`` (unknown fields such as tool
calls are rejected). Agents never act: they cannot fetch, run tools or validate live.
Where only active testing could decide, they report missing evidence (and, at most,
``needs_lab_validation``), never a guessed finding.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from pydantic import Field

from secassess.contracts.assessment import Assertion, ImpactAssessment, SpecialistDomain
from secassess.contracts.common import Confidence, FrozenModel
from secassess.contracts.finding import Severity

D = SpecialistDomain


class RawCandidate(FrozenModel):
    title: str = Field(min_length=5, max_length=300)
    claim: str = Field(min_length=10, max_length=4000)
    claim_key: str = Field(min_length=1, max_length=200)
    feature_ids: tuple[str, ...] = Field(min_length=1)
    test_case_ids: tuple[str, ...] = Field(min_length=1)
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    assertions: tuple[Assertion, ...] = Field(min_length=1)
    severity_proposed: Severity
    severity_justification: str = Field(min_length=10, max_length=2000)
    confidence: Confidence
    uncertainty: str = Field(min_length=3, max_length=2000)
    missing_evidence: tuple[str, ...] = ()
    impact: ImpactAssessment
    limitations: tuple[str, ...] = Field(min_length=1)
    needs_lab_validation: bool = False


class RawResult(FrozenModel):
    """The only accepted result shape. ``extra='forbid'`` rejects tool calls, actions,
    capability requests or anything else an agent might try to return."""

    candidates: tuple[RawCandidate, ...] = Field(default=(), max_length=50)
    missing_evidence: tuple[str, ...] = Field(default=(), max_length=50)
    notes: str | None = Field(default=None, max_length=2000)


@dataclass(frozen=True)
class ReviewPacket:
    task_id: str
    wave_id: str
    domain: SpecialistDomain
    project_id: str
    engagement_id: str
    environment: str
    features: list[dict[str, Any]]
    observations: list[dict[str, Any]]  # approved, integrity-checked, scope-labelled
    expected: list[dict[str, Any]]  # catalog objectives for these features
    skills: tuple[str, ...]
    knowledge: list[dict[str, Any]]
    impact: dict[str, ImpactAssessment]  # feature id -> observed impact
    should_stop: Callable[[], bool] = field(default=lambda: False)


class SpecialistAgent(Protocol):
    @property
    def domain(self) -> SpecialistDomain: ...

    @property
    def agent_id(self) -> str: ...

    def review(self, packet: ReviewPacket) -> dict[str, Any]: ...


# ----------------------------------------------------------------------- helpers
_SESSIONISH = re.compile(r"sess|sid|auth|token|jwt", re.I)
_CSRF = re.compile(r"csrf|xsrf|_token|authenticity", re.I)


def _features(p: ReviewPacket, *types: str) -> list[dict[str, Any]]:
    return [f for f in p.features if f["type"] in types]


def _obs(p: ReviewPacket, kind: str) -> list[dict[str, Any]]:
    return [o for o in p.observations if o["kind"] == kind]


def _feature_for_url(p: ReviewPacket, url: str, *types: str) -> dict[str, Any] | None:
    path = urlsplit(url).path or "/"
    for f in p.features:
        if (not types or f["type"] in types) and path in f["endpoints"]:
            return f
    return None


def _tc(p: ReviewPacket, tc: str, feature_id: str) -> bool:
    return any(e["test_case_id"] == tc and feature_id in e["feature_ids"] for e in p.expected)


def _cand(p: ReviewPacket, *, title: str, claim: str, key: str, feature: dict[str, Any],
          tc: str, obs: dict[str, Any], asserts: list[tuple[str, Any]], severity: Severity,
          justification: str, confidence: Confidence, uncertainty: str,
          missing: tuple[str, ...] = (), lab: bool = False,
          limitations: tuple[str, ...] = ()) -> dict[str, Any]:
    return RawCandidate(
        title=title, claim=claim, claim_key=key, feature_ids=(feature["id"],),
        test_case_ids=(tc,), evidence_ids=(obs["evidence_refs"][0],),
        assertions=tuple(Assertion(observation_id=obs["id"], attribute=a, equals=v)
                         for a, v in asserts),
        severity_proposed=severity, severity_justification=justification,
        confidence=confidence, uncertainty=uncertainty, missing_evidence=missing,
        impact=p.impact.get(feature["id"], ImpactAssessment()),
        limitations=limitations or ("Passive evidence review; no live validation performed.",),
        needs_lab_validation=lab,
    ).model_dump(mode="json")


# ---------------------------------------------------------------------- reviewers
class _Base:
    domain: SpecialistDomain

    @property
    def agent_id(self) -> str:
        return f"agent.review.{self.domain.value}"


class AuthenticationReviewer(_Base):
    domain = D.AUTHENTICATION

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out, missing = [], ["No failed-login attempts were observed; throttling/lockout "
                            "(TC-AUTH-002) needs an approved, bounded analyst test."]
        for o in _obs(p, "form"):
            a = o["attributes"]
            url = str(a.get("url", ""))
            f = _feature_for_url(p, url, "login", "mfa")
            if not (a.get("has_password_field") and url.startswith("http://") and f):
                continue
            if not _tc(p, "TC-AUTH-001", f["id"]):
                continue
            lab = p.environment == "isolated_lab"
            out.append(_cand(
                p, title="Login form submits credentials over cleartext HTTP",
                claim=f"The {f['label']} form posts a password field to {url} over HTTP, so "
                      "credentials are not protected in transit.",
                key="credentials_over_http", feature=f, tc="TC-AUTH-001", obs=o,
                asserts=[("url", url), ("has_password_field", True)],
                severity=Severity.LOW if lab else Severity.MEDIUM,
                justification=("Observed password form with an http:// action. "
                               + ("Isolated lab on loopback: transit exposure is limited, "
                                  "severity kept low." if lab else
                                  "Production origin: credentials exposed to network "
                                  "observers.")),
                confidence=Confidence.HIGH,
                uncertainty="Whether an HTTPS redirect exists in production was not observed.",
                missing=("HSTS/redirect behaviour on the HTTPS origin",)))
        return {"candidates": out, "missing_evidence": missing}


class SessionReviewer(_Base):
    domain = D.SESSION

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out = []
        feats = _features(p, "login", "mfa")
        for o in _obs(p, "cookie_attributes"):
            a = o["attributes"]
            name, origin = str(a.get("cookie_name", "")), str(a.get("origin", ""))
            f = next((x for x in feats if _tc(p, "TC-AUTH-004", x["id"])), None)
            if not (_SESSIONISH.search(name) and f):
                continue
            gaps: list[tuple[str, Any]] = [
                (k, False) for k in ("httponly",) if a.get(k) is False]
            if origin.startswith("https://") and a.get("secure") is False:
                gaps.append(("secure", False))
            if "samesite" in a and a["samesite"] is None:  # withheld/unknown is not absent
                gaps.append(("samesite", None))
            if not gaps:
                continue
            missing_flags = ", ".join(k for k, _ in gaps)
            out.append(_cand(
                p, title=f"Session cookie '{name}' lacks {missing_flags}",
                claim=f"The cookie '{name}' set by {origin} was observed without "
                      f"{missing_flags}.",
                key=f"cookie_flags:{name}", feature=f, tc="TC-AUTH-004", obs=o, asserts=gaps,
                severity=Severity.LOW,
                justification=f"Observed Set-Cookie attributes for '{name}' omit "
                              f"{missing_flags}; impact depends on XSS/CSRF exposure, not "
                              "observed.",
                confidence=Confidence.MEDIUM,
                uncertainty="Cookie purpose is inferred from its name; values were never "
                            "captured."))
        return {"candidates": out, "missing_evidence": [
            "Session renewal at login (TC-AUTH-005) needs analyst attestation."]}


class ConfigurationReviewer(_Base):
    domain = D.CONFIGURATION

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out = []
        for o in _obs(p, "security_header"):
            a = o["attributes"]
            if a.get("header") not in {"content-security-policy", "x-frame-options"} or a.get(
                    "state") != "missing":
                continue
            f = _feature_for_url(p, str(a.get("page", "")), "dashboard", "user_profile",
                                 "login", "admin")
            if not f or not _tc(p, "TC-CFG-001", f["id"]):
                continue
            out.append(_cand(
                p, title=f"{a['header']} missing on {f['label']}",
                claim=f"The page {a['page']} was served without {a['header']}.",
                key=f"missing_header:{a['header']}:{a['page']}", feature=f, tc="TC-CFG-001",
                obs=o, asserts=[("state", "missing"), ("header", a["header"])],
                severity=Severity.LOW,
                justification="Header absence observed on a single response; defence-in-"
                              "depth control, no exploitation observed.",
                confidence=Confidence.MEDIUM,
                uncertainty="Other responses or a proxy may set the header."))
        return {"candidates": out, "missing_evidence": []}


class ApiReviewer(_Base):
    domain = D.API

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out = []
        for o in _obs(p, "cors_header"):
            a = o["attributes"]
            if a.get("allow_origin") != "*" or str(a.get("allow_credentials")).lower() != "true":
                continue
            f = _feature_for_url(p, str(a.get("page", "")), "api")
            if f and _tc(p, "TC-API-006", f["id"]):
                out.append(_cand(
                    p, title="CORS allows any origin with credentials",
                    claim=f"{a['page']} returned Access-Control-Allow-Origin: * together with "
                          "Allow-Credentials: true.",
                    key=f"cors_wildcard:{a['page']}", feature=f, tc="TC-API-006", obs=o,
                    asserts=[("allow_origin", "*")], severity=Severity.LOW,
                    justification="Permissive CORS observed on an API response; browsers "
                                  "reject this combination, so practical impact is limited.",
                    confidence=Confidence.MEDIUM,
                    uncertainty="Browser enforcement and other endpoints not assessed."))
        missing = []
        if _features(p, "api") and not _obs(p, "rate_limit"):
            missing.append("No rate-limit indicators observed on API responses (TC-API-005).")
        missing.append("Object-level authorization (TC-API-001) needs two test roles.")
        return {"candidates": out, "missing_evidence": missing}


class AuthorizationReviewer(_Base):
    domain = D.AUTHORIZATION

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out = []
        for f in _features(p, "user_profile", "admin"):
            if "none" not in f["auth"] or not _tc(p, "TC-API-001", f["id"]):
                continue
            o = next((x for x in _obs(p, "http_response")
                      if x["attributes"].get("status") == 200
                      and (urlsplit(str(x["attributes"].get("url"))).path in f["endpoints"])),
                     None)
            if o is None:
                continue
            out.append(_cand(
                p, title=f"{f['label']} reachable without authentication",
                claim=f"{f['label']} returned 200 to an unauthenticated request.",
                key=f"unauthenticated_access:{f['id']}", feature=f, tc="TC-API-001", obs=o,
                asserts=[("status", 200)], severity=Severity.MEDIUM,
                justification="Unauthenticated 2xx observed on account functionality; data "
                              "sensitivity of the response was not captured.",
                confidence=Confidence.MEDIUM,
                uncertainty="Response content was not stored; it may be a public view."))
        return {"candidates": out, "missing_evidence": [
            "Cross-role object access needs paired captures from two test roles."]}


class PrivacyReviewer(_Base):
    domain = D.PRIVACY

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out = []
        for o in _obs(p, "js_reference"):
            a = o["attributes"]
            if o["scope_status"] == "in_scope":
                continue
            f = _feature_for_url(p, str(a.get("script_url", "")), "content", "dashboard",
                                 "user_profile")
            if not f or not _tc(p, "TC-PRV-003", f["id"]):
                continue
            host = urlsplit(str(a.get("url"))).hostname
            out.append(_cand(
                p, title=f"In-scope script references third-party endpoint {host}",
                claim=f"{a['script_url']} contains a reference to {a['url']} outside the "
                      "engagement scope.",
                key=f"third_party_reference:{host}", feature=f, tc="TC-PRV-003", obs=o,
                asserts=[("url", a["url"]), ("script_url", a["script_url"])],
                severity=Severity.INFO,
                justification="Static reference only; no request or transmitted data was "
                              "observed.",
                confidence=Confidence.LOW,
                uncertainty="Whether the reference is used, and what it sends, is unknown.",
                missing=("Observed request to the third party with field names",)))
        return {"candidates": out, "missing_evidence": []}


class ClientInputReviewer(_Base):
    domain = D.CLIENT_INPUT

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        out = []
        lax = {str(o["attributes"].get("cookie_name")) for o in _obs(p, "cookie_attributes")
               if str(o["attributes"].get("samesite") or "").lower() in {"lax", "strict"}}
        for o in _obs(p, "form"):
            a = o["attributes"]
            names = [str(n) for n in a.get("field_names") or ()]
            f = _feature_for_url(p, str(a.get("url", "")))
            if (a.get("method") != "POST" or any(_CSRF.search(n) for n in names) or lax
                    or not f or not _tc(p, "TC-AUTH-009", f["id"])):
                continue
            out.append(_cand(
                p, title=f"State-changing form on {f['label']} without anti-CSRF token",
                claim=f"The POST form to {a['url']} has no token-like field and no SameSite "
                      "session cookie was observed.",
                key=f"csrf:{a['url']}", feature=f, tc="TC-AUTH-009", obs=o,
                asserts=[("method", "POST")], severity=Severity.LOW,
                justification="Absence inferred from field names and cookie attributes only.",
                confidence=Confidence.LOW,
                uncertainty="Origin/Referer checks or custom headers may protect the form.",
                lab=True))
        return {"candidates": out, "missing_evidence": [
            "Client-side rendering of untrusted input needs analyst manual review."]}


class _EvidenceGapReviewer(_Base):
    """Domains where passive evidence cannot support a finding: report what is missing."""

    MESSAGE = ""

    def review(self, p: ReviewPacket) -> dict[str, Any]:
        return {"candidates": [], "missing_evidence": [self.MESSAGE], "notes":
                "No candidate: passive evidence cannot support a conclusion here."}


class ServerInputReviewer(_EvidenceGapReviewer):
    domain = D.SERVER_INPUT
    MESSAGE = ("Server-side input handling needs isolated-lab validation or approved "
               "analyst testing; nothing was executed.")


class FileHandlingReviewer(_EvidenceGapReviewer):
    domain = D.FILE_HANDLING
    MESSAGE = "No file-upload handling was observed in approved evidence."


class BusinessLogicReviewer(_EvidenceGapReviewer):
    domain = D.BUSINESS_LOGIC
    MESSAGE = ("Workflow-order and value-validation objectives need an approved analyst "
               "walkthrough (TC-BIZ-001/003).")


class AiApplicationReviewer(_EvidenceGapReviewer):
    domain = D.AI_APPLICATION
    MESSAGE = "No AI application features (model endpoints, prompts) were observed."


DEFAULT_AGENTS: tuple[SpecialistAgent, ...] = (
    AuthenticationReviewer(), AuthorizationReviewer(), SessionReviewer(), ApiReviewer(),
    ClientInputReviewer(), ServerInputReviewer(), FileHandlingReviewer(),
    ConfigurationReviewer(), PrivacyReviewer(), BusinessLogicReviewer(),
    AiApplicationReviewer(),
)
