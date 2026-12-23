"""Ground truth for the Acme Demo Portal fixture, written by hand from the fixture code.

Used to measure mapping accuracy. Because the classifier was developed alongside this
fixture, accuracy here is a *regression baseline*, not evidence of generalisation; the
held-out corpus in tests/test_phase4_mapping.py serves that purpose.
"""

from __future__ import annotations

from secassess.contracts.mapping import FeatureType

# Route (as it appears as an endpoint label) -> expected feature type.
EXPECTED_FEATURES: dict[str, FeatureType] = {
    "/": FeatureType.CONTENT,
    "/docs-page": FeatureType.CONTENT,
    "/static/app.js": FeatureType.CONTENT,
    "/robots.txt": FeatureType.CONTENT,
    "/login": FeatureType.LOGIN,
    "/mfa": FeatureType.MFA,
    "/logout": FeatureType.LOGOUT,
    "/dashboard": FeatureType.DASHBOARD,
    "/profile": FeatureType.USER_PROFILE,
    "/whoami": FeatureType.USER_PROFILE,
    "/search": FeatureType.SEARCH,
    "/api/v1/items": FeatureType.API,
    "/api/limited": FeatureType.API,
    "/graphql": FeatureType.API,
    "/api/v1/admin/users": FeatureType.ADMIN,
    "/go": FeatureType.OTHER,
    "/waf-test": FeatureType.OTHER,
    "/live": FeatureType.OTHER,
}

# Route -> expected auth requirement, for routes whose behaviour is unambiguous.
EXPECTED_AUTH: dict[str, str] = {
    "/": "none",
    "/docs-page": "none",
    "/login": "none",
    "/dashboard": "authenticated_session",
    "/profile": "authenticated_session",
    "/search": "authenticated_session",
    "/api/v1/items": "authenticated_session",
}

# Login workflow the analyst follows in the fixture.
EXPECTED_LOGIN_FLOW: tuple[str, ...] = ("/login", "/mfa", "/dashboard")
