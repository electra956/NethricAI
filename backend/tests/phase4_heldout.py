"""Held-out labelled routes, written independently of the fixture and NOT used to tune
the classifier. Labels reflect how an assessor would group the route for testing."""

from secassess.contracts.mapping import FeatureType as F

HELD_OUT: tuple[tuple[str, F], ...] = (
    ("/auth/login", F.LOGIN),
    ("/users/sign_in", F.LOGIN),
    ("/session/new", F.LOGIN),
    ("/oauth/authorize", F.LOGIN),
    ("/account/password/forgot", F.PASSWORD_RESET),
    ("/password/reset/confirm", F.PASSWORD_RESET),
    ("/signup", F.REGISTRATION),
    ("/accounts/register", F.REGISTRATION),
    ("/logout", F.LOGOUT),
    ("/auth/2fa/verify", F.MFA),
    ("/settings/profile", F.USER_PROFILE),
    ("/account", F.USER_PROFILE),
    ("/me", F.USER_PROFILE),
    ("/account/delete", F.PRIVACY),
    ("/privacy/export", F.PRIVACY),
    ("/consent", F.PRIVACY),
    ("/checkout/payment", F.BUSINESS_WORKFLOW),
    ("/cart", F.BUSINESS_WORKFLOW),
    ("/transfer/confirm", F.BUSINESS_WORKFLOW),
    ("/admin/users", F.ADMIN),
    ("/api/v1/admin/settings", F.ADMIN),
    ("/api/v2/orders/{id}", F.API),
    ("/api/v1/invoices", F.API),
    ("/graphql", F.API),
    ("/search", F.SEARCH),
    ("/dashboard", F.DASHBOARD),
    ("/home", F.DASHBOARD),
    ("/about", F.CONTENT),
    ("/help/faq", F.CONTENT),
    ("/static/main.css", F.CONTENT),
    ("/upload", F.FILE_UPLOAD),
    ("/documents/upload", F.FILE_UPLOAD),
)
