"""Read-only API surface and static architecture boundary checks."""

from __future__ import annotations

import ast
from pathlib import Path

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from secassess.api.app import create_app
from secassess.wiring import build_core

SRC = Path(__file__).resolve().parents[1] / "src" / "secassess"


def test_health_and_status_report_disabled() -> None:
    client = TestClient(create_app(core=build_core()))
    assert client.get("/health").json() == {"status": "ok"}
    body = client.get("/api/v1/policy/status").json()
    assert body["workers_enabled"] is False
    assert body["active_validation_enabled"] is False
    assert body["capabilities"] and not any(c["enabled"] for c in body["capabilities"])


def test_api_is_read_only() -> None:
    app = create_app(core=build_core())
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


def test_no_shell_or_raw_network_tooling_outside_models() -> None:
    # Per ADR-012, httpx is allowed exclusively inside secassess/models/ adapters.
    # Per ADR-016, playwright and socket are allowed exclusively inside secassess/workers/.
    always_forbidden = {
        "subprocess",
        "requests",
        "urllib.request",
        "pty",
        "asyncio.subprocess",
        "paramiko",
    }
    worker_only = {"playwright", "socket"}
    for p in SRC.rglob("*.py"):
        rel = p.relative_to(SRC)
        imports = _imports(p)
        bad = {m for m in imports if m in always_forbidden or m.split(".")[0] in always_forbidden}
        assert not bad, f"{rel} imports {bad}"
        if rel.parts[0] != "workers":
            wbad = {m for m in imports if m.split(".")[0] in worker_only}
            assert not wbad, f"{rel} imports {wbad} outside secassess/workers/"
        if rel.parts[0] != "models":
            http_bad = {m for m in imports if m == "httpx" or m.startswith("httpx.")}
            assert not http_bad, f"{rel} must not import httpx outside secassess/models/"


def test_workers_only_imported_lazily_by_composition_root() -> None:
    # Recon modules and the browser workspace are driver-independent; nothing imports the
    # Playwright worker at module level (the platform imports it lazily when configured).
    for p in SRC.rglob("*.py"):
        rel = p.relative_to(SRC)
        if rel.parts[0] == "workers":
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"))
        top = [n for n in tree.body if isinstance(n, ast.Import | ast.ImportFrom)]
        mods = {getattr(n, "module", None) or "" for n in top} | {
            a.name for n in top if isinstance(n, ast.Import) for a in n.names
        }
        assert not any(m.startswith("secassess.workers") for m in mods), rel
    for pkg in ("recon", "browser"):
        deps = _package_imports(pkg)
        assert not any(m.startswith(("secassess.api", "secassess.storage")) for m in deps), pkg


def test_contracts_depend_on_nothing_internal() -> None:
    internal = {m for m in _package_imports("contracts") if m.startswith("secassess")}
    assert all(m.startswith("secassess.contracts") for m in internal), internal


def test_policy_does_not_depend_on_execution_or_api() -> None:
    for pkg in ("policy", "security", "audit", "contracts"):
        deps = _package_imports(pkg)
        assert not any(m.startswith(("secassess.execution", "secassess.api")) for m in deps), pkg


def test_orchestrator_cannot_grant_itself_authority() -> None:
    # Phase 6: the orchestrator may *ask* the policy service; it never enables capabilities,
    # registers handlers or engagements, changes engagement status or touches drivers.
    forbidden_calls = ("capabilities.enable", "register_handler", "engagements.register",
                       "set_status", "kill_all", "BrowserWorkspace", "PlaywrightDriver")
    for p in (SRC / "orchestrator").rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        for call in forbidden_calls:
            assert call not in text, f"{p.name} references {call}"
        mods = _imports(p)
        assert not any(m.startswith(("secassess.workers", "secassess.browser", "httpx",
                                     "socket", "subprocess")) for m in mods), p.name


def test_specialist_agents_are_tool_less() -> None:
    # Phase 7: specialists see a ReviewPacket only; they cannot reach the gate, policy,
    # drivers, model adapters, storage, network or subprocesses.
    mods = _imports(SRC / "review" / "specialists.py")
    banned = ("secassess.execution", "secassess.policy", "secassess.browser",
              "secassess.workers", "secassess.models", "secassess.storage", "secassess.api",
              "httpx", "socket", "subprocess", "playwright")
    assert not any(m.startswith(banned) for m in mods), mods
