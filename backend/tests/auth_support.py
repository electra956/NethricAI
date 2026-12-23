"""Account helpers for API tests under closed registration (Phase 9, ADR-049).

The first account on a fresh platform bootstraps through /auth/register; every later
account is created by that administrator via POST /api/v1/admin/users, then signs in.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient


def register_user(c: TestClient, email: str, name: str | None = None,
                  password: str = "StrongPass123!",
                  roles: tuple[str, ...] = ("analyst",)) -> tuple[dict[str, Any], dict[str, str]]:
    name = name or email.split("@")[0]
    admin: dict[str, str] | None = getattr(c, "_secassess_admin", None)
    if admin is None:
        r = c.post("/api/v1/auth/register",
                   json={"email": email, "display_name": name, "password": password})
        assert r.status_code == 201, r.text
        hdr = {"Authorization": f"Bearer {r.json()['access_token']}"}
        c._secassess_admin = hdr  # type: ignore[attr-defined]
        return r.json()["user"], hdr
    r = c.post("/api/v1/admin/users", headers=admin, json={
        "email": email, "display_name": name, "password": password, "roles": list(roles)})
    assert r.status_code == 201, r.text
    r = c.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["user"], {"Authorization": f"Bearer {r.json()['access_token']}"}
