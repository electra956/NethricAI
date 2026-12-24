"""Render the versioned compose project from config. It is pure file generation: nothing
is started, pulled or sent."""

from __future__ import annotations

import hashlib
from importlib import resources
from pathlib import Path
from typing import Any

from nethric_ai.paths import Paths
from nethric_ai.runner import Compose, Docker
from nethric_ai.secrets_store import write_env

ASSETS = ("compose.yml", "demo.compose.yml", "prometheus.yml", "alerts.yml")
TEMPLATE_SCHEMA = 1


def asset_text(name: str) -> str:
    ref = resources.files("nethric_ai").joinpath("assets").joinpath(name)
    return ref.read_text(encoding="utf-8")


def template_digest() -> str:
    h = hashlib.sha256()
    for name in ASSETS:
        h.update(asset_text(name).encode())
    return h.hexdigest()[:16]


def _backend_env(cfg: dict[str, Any]) -> dict[str, str]:
    m, e, g = cfg["models"], cfg["embeddings"], cfg["governance"]
    env = {
        "SECASSESS_ENV": "production",
        # The dashboard is served same-origin through the edge: no cross-origin access.
        "SECASSESS_CORS_ORIGINS": "",
        "SECASSESS_COOKIE_SECURE": "true",
        "SECASSESS_HSTS": "true",
        "SECASSESS_SELF_REGISTRATION": "false",
        "SECASSESS_SESSION_HOURS": str(g["session_hours"]),
        "SECASSESS_LOGIN_MAX_FAILURES": str(g["login_max_failures"]),
        "SECASSESS_WORKERS_ENABLED": str(bool(g["workers_enabled"])).lower(),
        "SECASSESS_WORKERS_ACKNOWLEDGED": str(bool(g["workers_enabled"])).lower(),
        "SECASSESS_TRACE_EXPORT": "langsmith" if g["trace_export"] else "",
        "SECASSESS_EMBEDDING_PROVIDER": e["provider"],
        "SECASSESS_EMBEDDING_DIM": str(e["dim"]),
        "SECASSESS_EMBEDDING_BASE_URL": e["base_url"],
        "SECASSESS_EMBEDDING_MODEL": e["model"],
        "SECASSESS_ALLOWED_EGRESS_HOSTS": ",".join(m["allowed_egress_hosts"]),
        "SECASSESS_BOOTSTRAP_ADMIN_EMAIL": cfg["admin"]["email"],
        "SECASSESS_BOOTSTRAP_ADMIN_NAME": cfg["admin"]["display_name"],
        "SECASSESS_CHECKPOINT_PATH": "/var/lib/nethric/checkpoints.db",
        "NO_PROXY": "postgres,localhost,127.0.0.1",
    }
    if cfg["optional_services"]["egress"]:
        env["HTTPS_PROXY"] = "http://egress-proxy:3128"
    if not g["metrics"]:
        env["SECASSESS_METRICS_TOKEN"] = ""  # overrides the generated token: /metrics off
    return env


def _squid(hosts: list[str]) -> str:
    acl = " ".join("." + h.lstrip(".") for h in hosts) or ".invalid"
    return ("# Rendered by nethric-ai from models.allowed_egress_hosts\nhttp_port 3128\n"
            f"acl allowed_hosts dstdomain {acl}\nacl SSL_ports port 443\n"
            "acl CONNECT method CONNECT\nhttp_access deny CONNECT !SSL_ports\n"
            "http_access allow CONNECT allowed_hosts\nhttp_access deny all\n"
            "cache deny all\naccess_log stdio:/dev/stdout\n")


def render(paths: Paths, cfg: dict[str, Any]) -> list[str]:
    """Write the compose project. Returns the files written."""
    d = paths.compose_dir
    d.mkdir(parents=True, exist_ok=True)
    written = []
    for name in ASSETS:
        (d / name).write_text(asset_text(name), encoding="utf-8", newline="\n")
        written.append(name)
    (d / "squid.conf").write_text(_squid(cfg["models"]["allowed_egress_hosts"]),
                                  encoding="utf-8", newline="\n")
    n = cfg["network"]
    port = int(n["https_port"])
    target = "https://$host" + ("" if port == 443 else f":{port}") + "$request_uri"
    (d / "edge-redirect.inc").write_text(
        f"# Rendered by nethric-ai: HTTP -> HTTPS on the published port\nreturn 308 {target};\n",
        encoding="utf-8", newline="\n")
    tls_dir = Path(n["cert_path"]).parent if n["tls"] == "provided" else paths.tls_dir
    compose_env = {
        "NETHRIC_PROJECT": cfg["project_name"],
        "NETHRIC_VERSION": cfg["version"],
        "NETHRIC_REGISTRY": cfg["registry"],
        "NETHRIC_BIND": n["bind_address"],
        "NETHRIC_HTTPS_PORT": str(n["https_port"]),
        "NETHRIC_HTTP_PORT": str(n["http_port"]),
        "NETHRIC_DEMO_PORT": str(cfg.get("demo_port", 9443)),
        "NETHRIC_TLS_DIR": tls_dir.resolve().as_posix(),
        "NETHRIC_SECRETS_DIR": paths.secrets_dir.resolve().as_posix(),
        "POSTGRES_DB": "secassess",
        "POSTGRES_USER": "secassess",
        "NETHRIC_TEMPLATE": f"{TEMPLATE_SCHEMA}:{template_digest()}",
    }
    (d / ".env").write_text("".join(f"{k}={v}\n" for k, v in sorted(compose_env.items())),
                            encoding="utf-8", newline="\n")
    write_env(d / "backend.env", _backend_env(cfg))
    return [*written, "squid.conf", "edge-redirect.inc", ".env", "backend.env"]


def profiles(cfg: dict[str, Any]) -> list[str]:
    return [p for p, on in cfg["optional_services"].items() if on]


def compose_for(paths: Paths, cfg: dict[str, Any], docker: Docker, *,
                demo: bool = False) -> Compose:
    if demo:
        return Compose(docker, paths.compose_dir, "nethric-demo", ["demo.compose.yml"], [])
    return Compose(docker, paths.compose_dir, cfg["project_name"], ["compose.yml"],
                   profiles(cfg))


def images(cfg: dict[str, Any], *, demo: bool = False) -> list[str]:
    r, v = cfg["registry"], cfg["version"]
    if demo:
        return [f"{r}/nethric-demo:{v}", f"{r}/nethric-edge:{v}"]
    out = [f"{r}/nethric-backend:{v}", f"{r}/nethric-edge:{v}",
           "pgvector/pgvector:0.8.0-pg16"]
    if cfg["optional_services"]["egress"]:
        out.append("ubuntu/squid:6.6-24.04_beta")
    if cfg["optional_services"]["monitoring"]:
        out.append("prom/prometheus:v2.55.1")
    return out
