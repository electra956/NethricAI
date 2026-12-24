"""`nethric-ai doctor`: read-only prerequisite and health checks.

Checks never install packages, start services, pull images or contact the network. Each
failing check carries a remedy the operator can apply themselves.
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import sys
from dataclasses import asdict, dataclass
from typing import Any

from nethric_ai import config as cfgmod
from nethric_ai.paths import Paths
from nethric_ai.runner import Docker

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"
MIN_COMPOSE = (2, 17)
MIN_DISK_GB = 10
MIN_MEM_GB = 4
SUPPORTED_ARCH = {"x86_64", "amd64"}
UNTESTED_ARCH = {"aarch64", "arm64"}


@dataclass
class Check:
    name: str
    status: str
    detail: str
    remedy: str = ""

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _ver(text: str | None) -> tuple[int, ...]:
    out = []
    for part in (text or "").split("-")[0].split("."):
        try:
            out.append(int(part))
        except ValueError:
            break
    return tuple(out)


def port_free(host: str, port: int) -> bool:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _mem_gb() -> float | None:
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) / 1024 / 1024
    except OSError:
        return None
    return None


def platform_check() -> Check:
    system, arch = platform.system(), platform.machine().lower()
    label = f"{system} {platform.release()} {arch}"
    if system == "Linux" and arch in SUPPORTED_ARCH:
        wsl = "microsoft" in platform.release().lower()
        return Check("platform", OK, label + (" (WSL2)" if wsl else ""))
    if arch in UNTESTED_ARCH or system in ("Darwin", "Windows"):
        return Check("platform", WARN, label + ": not tested by this release",
                     "Supported: Linux x86_64 (tested on Ubuntu 24.04 under WSL2). See "
                     "docs/install.md#platform-support")
    return Check("platform", FAIL, label + ": unsupported", "Use a Linux x86_64 host")


def run_checks(paths: Paths, docker: Docker, *, ports_owned_by_us: bool = False
               ) -> list[Check]:
    checks = [platform_check()]
    py = sys.version_info
    checks.append(Check("python", OK if py >= (3, 10) else FAIL,
                        f"{py.major}.{py.minor}.{py.micro}", "Python 3.10+ is required"))
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
        checks.append(Check("user", WARN, "running as root",
                            "Run nethric-ai as a regular user in the docker group, or "
                            "use rootless Docker"))
    else:
        checks.append(Check("user", OK, "non-root"))

    if not docker.available:
        checks.append(Check("docker", FAIL, "docker CLI not found",
                            "Install Docker Engine 24+ (https://docs.docker.com/engine/"
                            "install/). nethric-ai never installs OS packages itself."))
    else:
        server = docker.server_version()
        if server is None:
            checks.append(Check("docker", FAIL, "docker daemon not reachable",
                                "Start the Docker daemon and make sure your user may use it "
                                "(e.g. `sudo usermod -aG docker $USER`, then log in again)"))
        else:
            checks.append(Check("docker", OK if _ver(server) >= (24,) else WARN,
                                f"engine {server}", "Docker Engine 24+ is recommended"))
            info = docker.info()
            rootless = any("rootless" in str(o) for o in info.get("SecurityOptions", []))
            checks.append(Check("docker-mode", INFO,
                                "rootless" if rootless else "rootful daemon (default)"))
        cv = docker.compose_version()
        if cv is None:
            checks.append(Check("compose", FAIL, "docker compose v2 plugin not found",
                                "Install the Docker Compose v2 plugin"))
        else:
            checks.append(Check("compose", OK if _ver(cv) >= MIN_COMPOSE else FAIL,
                                f"compose {cv}", f"Compose {'.'.join(map(str, MIN_COMPOSE))}+"
                                " is required"))

    paths.home.mkdir(parents=True, exist_ok=True)
    free_gb = shutil.disk_usage(paths.home).free / 1024 ** 3
    checks.append(Check("disk", OK if free_gb >= MIN_DISK_GB else WARN,
                        f"{free_gb:.0f} GB free at {paths.home}",
                        f"At least {MIN_DISK_GB} GB is recommended for images and data"))
    mem = _mem_gb()
    checks.append(Check("memory", INFO if mem is None else (OK if mem >= MIN_MEM_GB else WARN),
                        "unknown on this OS" if mem is None else f"{mem:.1f} GB",
                        f"At least {MIN_MEM_GB} GB is recommended"))

    cfg: dict[str, Any] | None = None
    try:
        cfg = cfgmod.load(paths.config)
        problems = cfgmod.validate(cfg)
        checks.append(Check("config", FAIL if problems else OK,
                            "; ".join(problems) or str(paths.config),
                            "Fix with `nethric-ai config set` or rerun `nethric-ai setup`"))
    except cfgmod.ConfigError as exc:
        checks.append(Check("config", WARN, str(exc), "Run `nethric-ai setup`"))

    if cfg is not None:
        n = cfg["network"]
        for key in ("https_port", "http_port"):
            port = int(n[key])
            if port_free(n["bind_address"], port):
                checks.append(Check(f"port-{port}", OK, f"{n['bind_address']}:{port} free"))
            elif ports_owned_by_us:
                checks.append(Check(f"port-{port}", OK, f"{n['bind_address']}:{port} in use "
                                    "by this Nethric deployment"))
            else:
                checks.append(Check(f"port-{port}", FAIL,
                                    f"{n['bind_address']}:{port} is already in use",
                                    f"Stop the other service or choose another port: "
                                    f"`nethric-ai config set network.{key} <port>`"))
        if paths.secrets_env.exists():
            mode = paths.secrets_env.stat().st_mode & 0o777
            if os.name == "posix" and mode & 0o077:
                checks.append(Check("secrets", FAIL, f"{paths.secrets_env} mode {oct(mode)}",
                                    f"chmod 600 {paths.secrets_env}"))
            else:
                checks.append(Check("secrets", OK, "present, private"))
        else:
            checks.append(Check("secrets", FAIL, "missing", "Run `nethric-ai setup`"))
    return checks


def summary(checks: list[Check]) -> str:
    worst = FAIL if any(c.status == FAIL for c in checks) else (
        WARN if any(c.status == WARN for c in checks) else OK)
    return worst
