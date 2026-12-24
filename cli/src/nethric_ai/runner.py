"""Docker / Docker Compose invocation with fixed argument lists (never a shell).

``Docker`` is the only place that runs external programs. Tests replace it with a fake.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class Result:
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0


class Docker:
    def __init__(self, binary: str | None = None) -> None:
        self.binary = binary or os.environ.get("NETHRIC_DOCKER") or shutil.which("docker")

    @property
    def available(self) -> bool:
        return bool(self.binary)

    def run(self, args: list[str], *, stdin: bytes | None = None, capture: bool = True,
            timeout: float | None = 600, stdout_file: Path | None = None) -> Result:
        if not self.binary:
            return Result(127, "", "docker CLI not found on PATH")
        try:
            return self._run(args, stdin=stdin, capture=capture, timeout=timeout,
                             stdout_file=stdout_file)
        except subprocess.TimeoutExpired:
            # A busy host must produce a clear error, never a traceback.
            return Result(124, "", f"docker {' '.join(args[:2])} timed out after {timeout}s")

    def _run(self, args: list[str], *, stdin: bytes | None, capture: bool,
             timeout: float | None, stdout_file: Path | None) -> Result:
        assert self.binary
        argv = [self.binary, *args]
        if stdout_file is not None:
            with stdout_file.open("wb") as fh:
                p = subprocess.run(argv, input=stdin, stdout=fh, stderr=subprocess.PIPE,
                                   timeout=timeout, check=False)
            return Result(p.returncode, "", p.stderr.decode("utf-8", "replace"))
        if not capture:
            p2 = subprocess.run(argv, input=stdin, timeout=timeout, check=False)
            return Result(p2.returncode, "", "")
        p3 = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout,
                            check=False)
        return Result(p3.returncode, p3.stdout.decode("utf-8", "replace"),
                      p3.stderr.decode("utf-8", "replace"))

    # -------------------------------------------------------------- queries
    def server_version(self) -> str | None:
        r = self.run(["version", "--format", "{{.Server.Version}}"], timeout=60)
        return r.out.strip() or None if r.ok else None

    def compose_version(self) -> str | None:
        r = self.run(["compose", "version", "--short"], timeout=60)
        return r.out.strip().lstrip("v") or None if r.ok else None

    def info(self) -> dict[str, Any]:
        r = self.run(["info", "--format", "{{json .}}"], timeout=60)
        if not r.ok:
            return {}
        try:
            data: dict[str, Any] = json.loads(r.out)
            return data
        except json.JSONDecodeError:
            return {}

    def image_present(self, ref: str) -> bool:
        return self.run(["image", "inspect", ref], timeout=30).ok


class Compose:
    """``docker compose`` bound to one rendered project directory."""

    def __init__(self, docker: Docker, project_dir: Path, project: str, files: list[str],
                 profiles: list[str]) -> None:
        self.docker = docker
        self.project_dir = project_dir
        self.project = project
        self.files = files
        self.profiles = profiles

    def args(self, *rest: str) -> list[str]:
        a = ["compose", "--project-directory", str(self.project_dir), "-p", self.project,
             "--env-file", str(self.project_dir / ".env")]
        for f in self.files:
            a += ["-f", str(self.project_dir / f)]
        for p in self.profiles:
            a += ["--profile", p]
        return [*a, *rest]

    def __call__(self, *rest: str, **kw: Any) -> Result:
        return self.docker.run(self.args(*rest), **kw)

    def ps(self) -> list[dict[str, Any]]:
        r = self(("ps"), "--all", "--format", "json", timeout=60)
        if not r.ok or not r.out.strip():
            return []
        text = r.out.strip()
        if text.startswith("["):
            rows: list[dict[str, Any]] = json.loads(text)
            return rows
        return [json.loads(line) for line in text.splitlines() if line.strip()]
