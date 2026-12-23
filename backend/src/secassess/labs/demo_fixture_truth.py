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

# Phase 8 demo-lab routes (visited by the end-to-end demo, not by the Phase 4 walk).
# Object routes are normalised by the mapper to a template label.
EXPECTED_FEATURES_PHASE8: dict[str, FeatureType] = {
    "/password/forgot": FeatureType.PASSWORD_RESET,
    "/password/reset": FeatureType.PASSWORD_RESET,
    "/admin": FeatureType.ADMIN,
    "/admin/users": FeatureType.ADMIN,
    "/api/v1/users/{id}": FeatureType.API,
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

EXPECTED_AUTH_PHASE8: dict[str, str] = {
    "/password/forgot": "none",
    "/password/reset": "none",
    "/admin": "authenticated_session",
    "/api/v1/users/{id}": "authenticated_session",
}

# Login workflow the analyst follows in the fixture.
EXPECTED_LOGIN_FLOW: tuple[str, ...] = ("/login", "/mfa", "/dashboard")

# Phase 8: deterministic role ground truth. (route, fixture role) -> expected HTTP status
# for an authenticated session of that role; "anonymous" means no session. Users can read
# only their own record (id 1 = demo-user, id 2 = demo-admin); admins can read any record.
EXPECTED_ROLE_ACCESS: dict[tuple[str, str], int] = {
    ("/admin", "anonymous"): 303,
    ("/admin", "user"): 403,
    ("/admin", "admin"): 200,
    ("/admin/users", "user"): 403,
    ("/admin/users", "admin"): 200,
    ("/api/v1/users/1", "anonymous"): 401,
    ("/api/v1/users/1", "user"): 200,
    ("/api/v1/users/2", "user"): 403,
    ("/api/v1/users/1", "admin"): 200,
    ("/api/v1/users/9", "admin"): 404,
    ("/password/forgot", "anonymous"): 200,
    ("/password/reset", "anonymous"): 200,
    ("/profile", "anonymous"): 303,
    ("/profile", "user"): 200,
}
