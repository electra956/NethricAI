from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from nethric_ai import cli as climod
from nethric_ai import ops
from nethric_ai.runner import Docker, Result

PASSWORD = "Correct-Horse-Battery-9"


class FakeDocker(Docker):
    """Scripted docker: records every argv, answers queries, never runs anything."""

    def __init__(self, *, installed: bool = True, daemon: bool = True,
                 images: set[str] | None = None, running: bool = False) -> None:
        super().__init__(binary="docker" if installed else "")
        self.binary = "docker" if installed else None
        self.daemon = daemon
        self.images = images if images is not None else set()
        self.running = running
        self.calls: list[list[str]] = []
        self.responders: list[Callable[[list[str]], Result | None]] = []

    def run(self, args: list[str], **kw: Any) -> Result:
        if not self.binary:
            return Result(127, "", "not found")
        self.calls.append(args)
        for responder in self.responders:
            r = responder(args)
            if r is not None:
                return r
        if args[:1] == ["version"]:
            return Result(0, "27.5.1\n", "") if self.daemon else Result(1, "", "no daemon")
        if args[:2] == ["compose", "version"]:
            return Result(0, "2.32.4\n", "")
        if args[:1] == ["info"]:
            return Result(0, json.dumps({"SecurityOptions": []}), "")
        if args[:2] == ["image", "inspect"]:
            return Result(0 if args[2] in self.images else 1, "", "")
        if args[:1] == ["pull"]:
            self.images.add(args[1])
            return Result(0, "", "")
        if args[0] == "compose" and "ps" in args:
            rows = [{"Service": s, "State": "running", "Health": "healthy", "Image": "x"}
                    for s in ("postgres", "backend", "edge")] if self.running else []
            return Result(0, json.dumps(rows), "")
        if args[0] == "compose" and "up" in args:
            self.running = True
        if args[0] == "compose" and "down" in args:
            self.running = False
        if args[0] == "compose" and "pg_dump" in args and kw.get("stdout_file"):
            Path(kw["stdout_file"]).write_bytes(b"PGDMP fake archive")
        return Result(0, "", "")

    def compose_verbs(self) -> list[str]:
        verbs = []
        for a in self.calls:
            if a[0] == "compose" and "--env-file" in a:
                rest = a[a.index("--env-file") + 2:]
                while rest and rest[0] in ("-f", "--profile"):
                    rest = rest[2:]
                verbs.append(" ".join(rest))
        return verbs


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "nethric-home"
    monkeypatch.setenv("NETHRIC_HOME", str(h))
    monkeypatch.setenv("NETHRIC_ADMIN_PASSWORD", PASSWORD)
    return h


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeDocker]:
    d = FakeDocker()
    monkeypatch.setattr(climod, "Docker", lambda: d)
    monkeypatch.setattr(ops, "wait_ready", lambda *a, **k: {"status": "ready", "database": "ok",
                                                            "audit_chain": "ok"})
    yield d


@pytest.fixture
def run() -> Callable[..., Any]:
    runner = CliRunner()

    def _run(*args: str, input: str | None = None) -> Any:
        return runner.invoke(climod.app, list(args), input=input)

    return _run


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def configured(home: Path, run: Callable[..., Any], fake: FakeDocker, tmp_path: Path) -> Path:
    # Free ports, so the tests never depend on what else runs on this host.
    ans = tmp_path / "ports.json"
    ans.write_text(json.dumps({"network": {"https_port": _free_port(),
                                           "http_port": _free_port()}}))
    r = run("setup", "--non-interactive", "--admin-email", "admin@example.org",
            "--answers", str(ans))
    assert r.exit_code == 0, r.output
    return home
