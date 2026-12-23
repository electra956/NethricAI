"""Independent ground truth for candidate claims, computed by probing the fixture itself.

A claim is *true* only if a direct, non-agent check of the lab application confirms it.
The oracle does not share code with the specialists.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from secassess.labs.demo_fixture import FIXTURE_USERS, MFA_CODE

BASE = "http://127.0.0.1:8765"


class FixtureOracle:
    def __init__(self, app: FastAPI) -> None:
        self._anon = TestClient(app, base_url=BASE, follow_redirects=False)
        self._admin = TestClient(app, base_url=BASE, follow_redirects=False)
        pw = FIXTURE_USERS["demo-admin"][0]
        self._admin.post("/login", data={"username": "demo-admin", "password": pw})
        self._admin.post("/mfa", data={"code": MFA_CODE})

    def _get(self, url: str) -> Any:
        path = url.removeprefix(BASE) or "/"
        r = self._admin.get(path)
        return r if r.status_code < 300 else self._anon.get(path)

    def claim_is_true(self, claim_key: str) -> bool | None:
        """True/False when the claim type is understood; None when it is not checkable."""
        if claim_key == "credentials_over_http":
            page = self._anon.get("/login").text
            m = re.search(r'<form[^>]*id="login-form"[^>]*action="([^"]*)"', page)
            return bool(m) and BASE.startswith("http://") and not m.group(1).startswith("https:")
        if claim_key.startswith("missing_header:"):
            _, header, url = claim_key.split(":", 2)
            return header.lower() not in {k.lower() for k in self._get(url).headers}
        if claim_key.startswith("third_party_reference:"):
            host = claim_key.split(":", 1)[1]
            return host in self._anon.get("/static/app.js").text
        return None
