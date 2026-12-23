"""Deterministic inventory exports of the Acme Demo Portal lab fixture (Phase 6 demo/tests).

``PAGES`` is a first capture (pages, login form, an auth redirect). ``API`` is a later
analyst capture after an approved follow-up: a rate-limited endpoint and a script with
API references. Lab-only data for an ``isolated_lab`` engagement on 127.0.0.1:8765.
"""

from __future__ import annotations

from typing import Any

BASE = "http://127.0.0.1:8765"

PAGES: dict[str, Any] = {"records": [
    {"type": "http", "url": f"{BASE}/", "status": 200, "title": "Acme Demo Portal",
     "headers": {"Content-Type": "text/html", "Server": "DemoFixture/1.0"}},
    {"type": "http", "url": f"{BASE}/login", "status": 200, "title": "Sign in",
     "headers": {"Content-Type": "text/html",
                 "Set-Cookie": "demo_pre_mfa=x; HttpOnly; SameSite=Lax"}},
    {"type": "form", "form": {"page_url": f"{BASE}/login", "action": f"{BASE}/login",
                              "method": "POST", "fields": [
                                  {"name": "username", "type": "text",
                                   "autocomplete": "username", "required": True},
                                  {"name": "password", "type": "password",
                                   "autocomplete": "current-password", "required": True}]}},
    {"type": "http", "url": f"{BASE}/dashboard", "status": 303,
     "headers": {"Location": "/login?next=/dashboard"}},
    {"type": "http", "url": f"{BASE}/profile", "status": 200, "title": "Profile",
     "headers": {"Content-Type": "text/html"}},
]}
API: dict[str, Any] = {"records": [
    {"type": "http", "url": f"{BASE}/api/limited", "status": 429, "resource_type": "xhr",
     "headers": {"Retry-After": "120", "X-RateLimit-Limit": "10"}},
    {"type": "script", "url": f"{BASE}/static/app.js",
     "content": "fetch('/api/v1/items'); const A='/api/v1/admin/users'; const G='/graphql';"
                " const T='https://telemetry.thirdparty.example/collect';"},
]}


