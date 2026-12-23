"""Deterministic local demo fixture ("Acme Demo Portal") for isolated-lab tests only.

A tiny ASGI app with fixed pages, two test roles, password + MFA login, a JSON API,
a script with API references, an open redirect, an excluded admin area, a rate-limited
endpoint and a WAF-style block. It contains no real vulnerabilities to exploit and must
only be served on a loopback address declared as a ``lab_host`` of an ``isolated_lab``
engagement. Credentials below are fixture-only test values.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

MFA_CODE = "424242"
USER_IDS = {"demo-user": 1, "demo-admin": 2}  # deterministic object identifiers
FIXTURE_USERS: dict[str, tuple[str, str]] = {
    # username: (password, role) -- lab-only test identities
    "demo-user": ("fixture-user-pass", "user"),
    "demo-admin": ("fixture-admin-pass", "admin"),
}
SESSION_COOKIE = "demo_session"
PRE_MFA_COOKIE = "demo_pre_mfa"

_BASE_HEADERS = {
    "Server": "DemoFixture/1.0",
    "X-Powered-By": "DemoFramework/2.3",
    "X-Content-Type-Options": "nosniff",
}

APP_JS = """// Acme Demo Portal client (fixture)
const API_BASE = "/api/v1";
async function loadItems() {
  const r = await fetch("/api/v1/items", { credentials: "same-origin" });
  return r.json();
}
const ADMIN_USERS = "/api/v1/admin/users";
const GRAPH = "/graphql";
const TELEMETRY = "https://telemetry.thirdparty.example/collect";
const itemUrl = (id) => `/api/v1/items/${id}`;
document.addEventListener("DOMContentLoaded", () => {
  const el = document.getElementById("items");
  if (el) {
    loadItems().then(d => { el.textContent = d.items.length + " items"; }).catch(() => {});
  }
});
"""


@dataclass
class FixtureState:
    sessions: dict[str, tuple[str, str]] = field(default_factory=dict)  # token -> (user, role)
    pre_mfa: dict[str, str] = field(default_factory=dict)  # token -> user
    issued_tokens: list[str] = field(default_factory=list)  # for leak assertions in tests
    lock: threading.Lock = field(default_factory=threading.Lock)

    reset_requests: int = 0

    def expire_all_sessions(self) -> None:
        with self.lock:
            self.sessions.clear()
            self.pre_mfa.clear()

    def reset(self) -> None:
        """Return the lab to its initial deterministic state (resettable demo lab)."""
        with self.lock:
            self.sessions.clear()
            self.pre_mfa.clear()
            self.issued_tokens.clear()
            self.reset_requests = 0


def _page(title: str, body: str, *, extra_headers: dict[str, str] | None = None) -> HTMLResponse:
    html = (
        f"<!doctype html><html><head><title>{title}</title>"
        f'<script src="/static/app.js"></script></head><body>{body}</body></html>'
    )
    return HTMLResponse(html, headers={**_BASE_HEADERS, **(extra_headers or {})})


def create_demo_app() -> tuple[FastAPI, FixtureState]:
    app = FastAPI(title="Acme Demo Portal (lab fixture)", docs_url=None, redoc_url=None)
    state = FixtureState()

    def _user(request: Request) -> tuple[str, str] | None:
        token = request.cookies.get(SESSION_COOKIE, "")
        with state.lock:
            return state.sessions.get(token)

    @app.get("/")
    def home() -> HTMLResponse:
        return _page(
            "Acme Demo Portal",
            '<h1>Acme Demo Portal</h1><a href="/login">Sign in</a> '
            '<a href="/docs-page">Docs</a>',
        )

    @app.get("/docs-page")
    def docs_page() -> HTMLResponse:
        return _page("Docs", "<p>Public documentation.</p>", extra_headers={
            "Content-Security-Policy": "default-src 'self'",
            "Referrer-Policy": "same-origin",
        })

    @app.get("/login")
    def login_page() -> HTMLResponse:
        return _page(
            "Sign in",
            '<form id="login-form" method="post" action="/login">'
            '<input type="hidden" name="csrf" value="fixture-csrf-7f3a">'
            '<input id="username" name="username" type="text" autocomplete="username" required>'
            '<input id="password" name="password" type="password" '
            'autocomplete="current-password" required>'
            '<button id="login-submit" type="submit">Sign in</button></form>'
            '<a href="/password/forgot">Forgot password?</a>',
        )

    async def _form(request: Request) -> dict[str, str]:
        body = (await request.body())[:10_000].decode("utf-8", errors="replace")
        return {k: v[0] for k, v in parse_qs(body).items()}

    @app.post("/login")
    async def login(request: Request) -> Response:
        form = await _form(request)
        username, password = form.get("username", ""), form.get("password", "")
        expected = FIXTURE_USERS.get(username)
        if expected is None or not secrets.compare_digest(expected[0], password):
            return _page("Sign in failed", "<p>Invalid credentials</p>")
        token = secrets.token_hex(16)
        with state.lock:
            state.pre_mfa[token] = username
            state.issued_tokens.append(token)
        resp = RedirectResponse("/mfa", status_code=303, headers=_BASE_HEADERS)
        resp.set_cookie(PRE_MFA_COOKIE, token, httponly=True, samesite="lax")
        return resp

    @app.get("/mfa")
    def mfa_page() -> HTMLResponse:
        return _page(
            "Verify",
            '<form id="mfa-form" method="post" action="/mfa">'
            '<input id="code" name="code" type="text" inputmode="numeric" '
            'autocomplete="one-time-code" required>'
            '<button id="mfa-submit" type="submit">Verify</button></form>',
        )

    @app.post("/mfa")
    async def mfa(request: Request) -> Response:
        code = (await _form(request)).get("code", "")
        pre = request.cookies.get(PRE_MFA_COOKIE, "")
        with state.lock:
            username = state.pre_mfa.pop(pre, None)
        if username is None or not secrets.compare_digest(code, MFA_CODE):
            return RedirectResponse("/login?mfa=failed", status_code=303, headers=_BASE_HEADERS)
        token = secrets.token_hex(24)
        with state.lock:
            state.sessions[token] = (username, FIXTURE_USERS[username][1])
            state.issued_tokens.append(token)
        resp = RedirectResponse("/dashboard", status_code=303, headers=_BASE_HEADERS)
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax")
        resp.delete_cookie(PRE_MFA_COOKIE)
        return resp

    @app.get("/dashboard")
    def dashboard(request: Request) -> Response:
        who = _user(request)
        if who is None:
            return RedirectResponse(
                "/login?next=/dashboard", status_code=303, headers=_BASE_HEADERS
            )
        return _page(
            "Dashboard",
            f'<h1>Welcome {who[0]}</h1><p id="role">{who[1]}</p><div id="items"></div>'
            '<a href="/profile">Profile</a> <a href="/admin">Admin</a> '
            '<a href="/go?to=https://external.example/landing">Partner</a> '
            '<a href="/logout">Sign out</a>'
            '<form id="search" method="get" action="/search">'
            '<input name="q" type="search"></form>',
        )

    @app.get("/profile")
    def profile(request: Request) -> Response:
        if _user(request) is None:
            return RedirectResponse("/login?next=/profile", status_code=303, headers=_BASE_HEADERS)
        return _page(
            "Profile",
            '<form id="profile-form" method="post" action="/profile">'
            '<input name="email" type="email" value="demo@example.test">'
            '<input name="new_password" type="password" autocomplete="new-password">'
            '<input type="hidden" name="csrf" value="fixture-csrf-9b1c">'
            '<button type="submit">Save</button></form>',
        )

    @app.get("/search")
    def search(request: Request) -> Response:
        if _user(request) is None:
            return RedirectResponse("/login", status_code=303, headers=_BASE_HEADERS)
        return _page("Search", "<p>No results.</p>")

    @app.get("/api/v1/items")
    def items(request: Request) -> Response:
        if _user(request) is None:
            return JSONResponse(
                {"error": "unauthenticated"}, status_code=401, headers=_BASE_HEADERS
            )
        return JSONResponse(
            {"items": [{"id": 1, "name": "alpha"}, {"id": 2, "name": "beta"}]},
            headers={**_BASE_HEADERS, "X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "99"},
        )

    @app.get("/whoami")
    def whoami(request: Request) -> Response:
        who = _user(request)
        return JSONResponse({"user": who[0] if who else None, "role": who[1] if who else None})

    @app.get("/admin")
    def admin(request: Request) -> Response:
        who = _user(request)
        if who is None:
            return RedirectResponse("/login?next=/admin", status_code=303, headers=_BASE_HEADERS)
        if who[1] != "admin":
            return PlainTextResponse("Forbidden", status_code=403, headers=_BASE_HEADERS)
        return _page("Admin", '<h1>Administration</h1><a href="/admin/users">Users</a>')

    @app.get("/admin/users")
    def admin_users(request: Request) -> Response:
        who = _user(request)
        if who is None or who[1] != "admin":
            return PlainTextResponse("Forbidden", status_code=403, headers=_BASE_HEADERS)
        rows = "".join(f"<li>{u} ({FIXTURE_USERS[u][1]})</li>" for u in FIXTURE_USERS)
        return _page("Admin users", f"<ul>{rows}</ul>")

    @app.get("/password/forgot")
    def forgot_page() -> HTMLResponse:
        return _page(
            "Reset password",
            '<form id="forgot-form" method="post" action="/password/forgot">'
            '<input id="email" name="email" type="email" autocomplete="email" required>'
            '<button id="forgot-submit" type="submit">Send reset link</button></form>',
        )

    @app.post("/password/forgot")
    async def forgot(request: Request) -> HTMLResponse:
        await _form(request)
        with state.lock:
            state.reset_requests += 1
        # Same response whether or not the account exists (no enumeration).
        return _page("Check your email", "<p>If the account exists, a link was sent.</p>")

    @app.get("/password/reset")
    def reset_page() -> HTMLResponse:
        return _page(
            "Choose a new password",
            '<form id="reset-form" method="post" action="/password/reset">'
            '<input type="hidden" name="token" value="fixture-reset-token">'
            '<input id="new-password" name="password" type="password" '
            'autocomplete="new-password" required>'
            '<button id="reset-submit" type="submit">Save</button></form>',
        )

    @app.get("/api/v1/users/{user_id}")
    def api_user(user_id: int, request: Request) -> Response:
        who = _user(request)
        if who is None:
            return JSONResponse({"error": "unauthenticated"}, status_code=401,
                                headers=_BASE_HEADERS)
        if USER_IDS.get(who[0]) != user_id and who[1] != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403, headers=_BASE_HEADERS)
        name = next((u for u, i in USER_IDS.items() if i == user_id), None)
        if name is None:
            return JSONResponse({"error": "not found"}, status_code=404, headers=_BASE_HEADERS)
        return JSONResponse({"id": user_id, "username": name, "role": FIXTURE_USERS[name][1]},
                            headers=_BASE_HEADERS)

    @app.get("/go")
    def go(to: str = "/") -> Response:
        # Deliberate open redirect so tests can prove the workspace rechecks scope per hop.
        return RedirectResponse(to, status_code=302, headers=_BASE_HEADERS)

    @app.get("/api/limited")
    def limited() -> Response:
        return JSONResponse(
            {"error": "rate limited"},
            status_code=429,
            headers={**_BASE_HEADERS, "Retry-After": "120", "X-RateLimit-Limit": "10"},
        )

    @app.get("/waf-test")
    def waf_test() -> Response:
        return PlainTextResponse(
            "Request blocked", status_code=403, headers={**_BASE_HEADERS, "X-Demo-WAF": "block"}
        )

    @app.get("/logout")
    def logout(request: Request) -> Response:
        token = request.cookies.get(SESSION_COOKIE, "")
        with state.lock:
            state.sessions.pop(token, None)
        resp = RedirectResponse("/login?logged_out=1", status_code=303, headers=_BASE_HEADERS)
        resp.delete_cookie(SESSION_COOKIE)
        return resp

    @app.get("/static/app.js")
    def app_js() -> Response:
        return Response(APP_JS, media_type="application/javascript", headers=_BASE_HEADERS)

    @app.get("/live")
    def live() -> HTMLResponse:
        # Opens a WebSocket: the workspace must refuse the channel (no WS endpoint exists).
        return _page(
            "Live",
            '<p id="live">offline</p><script>'
            'try { new WebSocket("ws://" + location.host + "/ws"); } catch (e) {}'
            "</script>",
        )

    @app.get("/robots.txt")
    def robots() -> PlainTextResponse:
        return PlainTextResponse("User-agent: *\nDisallow: /admin\n", headers=_BASE_HEADERS)

    return app, state


SAMPLE_INVENTORY_LINES = """# lab fixture passive-style host list
127.0.0.1
portal.acme-demo.test
"""
