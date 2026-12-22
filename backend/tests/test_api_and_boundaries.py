"""Read-only API surface and static architecture boundary checks."""

from __future__ import annotations

import ast
from pathlib import Path

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from secassess.api.app import create_app

SRC = Path(__file__).resolve().parents[1] / "src" / "secassess"


def test_health_and_status_report_disabled() -> None:
    client = TestClient(create_app())
    assert client.get("/health").json() == {"status": "ok"}
    body = client.get("/api/v1/policy/status").json()
    assert body["workers_enabled"] is False
    assert body["active_validation_enabled"] is False
    assert body["capabilities"] and not any(c["enabled"] for c in body["capabilities"])


def test_api_is_read_only() -> None:
    app = create_app()
    methods = {m for r in app.routes if isinstance(r, APIRoute) for m in r.methods}
    assert methods <= {"GET", "HEAD"}


def _imports(path: Path) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module)
    return mods


def _package_imports(pkg: str) -> set[str]:
    out: set[str] = set()
    for p in (SRC / pkg).rglob("*.py"):
        out |= _imports(p)
    return out


def test_no_shell_or_raw_network_tooling_in_phase1() -> None:
    forbidden = {"subprocess", "socket", "requests", "httpx", "urllib.request", "pty",
                 "asyncio.subprocess", "paramiko", "playwright"}
    for p in SRC.rglob("*.py"):
        bad = {m for m in _imports(p) if m in forbidden or m.split(".")[0] in forbidden}
        assert not bad, f"{p.relative_to(SRC)} imports {bad}"


def test_contracts_depend_on_nothing_internal() -> None:
    internal = {m for m in _package_imports("contracts") if m.startswith("secassess")}
    assert all(m.startswith("secassess.contracts") for m in internal), internal


def test_policy_does_not_depend_on_execution_or_api() -> None:
    for pkg in ("policy", "security", "audit", "contracts"):
        deps = _package_imports(pkg)
        assert not any(m.startswith(("secassess.execution", "secassess.api")) for m in deps), pkg
