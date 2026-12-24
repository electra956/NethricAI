"""Deployment configuration (non-secret) and deployment state.

``config.json`` holds choices made in the setup wizard; it never contains secrets.
``state.json`` records what is installed (version, previous version, last backup) so that
``update --rollback`` knows where to return. Both are versioned and migrated forward.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from nethric_ai import DEFAULT_PRODUCT_VERSION, DEFAULT_REGISTRY

SCHEMA_VERSION = 1
# Containerized deployments have no route to host-local services (internal networks), so
# Ollama-on-host is not offered in this release; external providers go via the egress proxy.
MODEL_PROVIDERS = ("none", "openai_compatible", "anthropic")
EMBEDDING_PROVIDERS = ("local", "openai_compatible")

DEFAULTS: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "version": DEFAULT_PRODUCT_VERSION,
    "registry": DEFAULT_REGISTRY,
    "project_name": "nethric",
    "network": {
        "bind_address": "127.0.0.1",  # private by default: loopback only
        "hostname": "localhost",
        "https_port": 8443,
        "http_port": 8080,
        "tls": "self-signed",  # self-signed | provided
        "cert_path": "",
        "key_path": "",
    },
    "models": {
        "provider": "none",
        "base_url": "",
        "model": "",
        "allowed_egress_hosts": [],
    },
    "embeddings": {"provider": "local", "dim": 512, "base_url": "", "model": ""},
    "governance": {
        "workers_enabled": False,
        "session_hours": 8,
        "login_max_failures": 5,
        "retention_days": 365,
        "metrics": False,
        "trace_export": False,
    },
    "knowledge": {"max_upload_mb": 25, "default_visibility": "project"},
    "admin": {"email": "", "display_name": "Administrator"},
    "optional_services": {"egress": False, "monitoring": False},
}


class ConfigError(ValueError):
    pass


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def migrate(raw: dict[str, Any]) -> dict[str, Any]:
    """Bring an older config forward. Unknown future versions are refused, never guessed."""
    version = int(raw.get("schema_version", 1))
    if version > SCHEMA_VERSION:
        raise ConfigError(f"config schema {version} is newer than this CLI understands "
                          f"({SCHEMA_VERSION}); upgrade nethric-ai")
    return _merge(DEFAULTS, {**raw, "schema_version": SCHEMA_VERSION})


def validate(cfg: dict[str, Any]) -> list[str]:
    p: list[str] = []
    n = cfg["network"]
    try:
        ipaddress.ip_address(n["bind_address"])
    except ValueError:
        p.append(f"network.bind_address {n['bind_address']!r} is not an IP address")
    for key in ("https_port", "http_port"):
        port = n.get(key)
        if not isinstance(port, int) or not 1 <= port <= 65535:
            p.append(f"network.{key} must be an integer port")
    if n["https_port"] == n["http_port"]:
        p.append("network.https_port and network.http_port must differ")
    if n["tls"] not in ("self-signed", "provided"):
        p.append("network.tls must be 'self-signed' or 'provided'")
    if n["tls"] == "provided" and not (n["cert_path"] and n["key_path"]):
        p.append("network.cert_path and network.key_path are required with tls=provided")
    m = cfg["models"]
    if m["provider"] not in MODEL_PROVIDERS:
        p.append(f"models.provider must be one of {', '.join(MODEL_PROVIDERS)}")
    if m["provider"] in ("openai_compatible", "anthropic") and not m["allowed_egress_hosts"]:
        p.append("an external model provider needs models.allowed_egress_hosts (explicit "
                 "allow-list); external processing still needs per-project consent")
    if cfg["embeddings"]["provider"] not in EMBEDDING_PROVIDERS:
        p.append(f"embeddings.provider must be one of {', '.join(EMBEDDING_PROVIDERS)}")
    external = m["provider"] != "none" or cfg["embeddings"]["provider"] != "local"
    if external and not cfg["optional_services"]["egress"]:
        p.append("external model/embedding providers need optional_services.egress=true "
                 "(the only route out of the private networks)")
    g = cfg["governance"]
    if not 1 <= int(g["session_hours"]) <= 24:
        p.append("governance.session_hours must be 1..24")
    if int(g["retention_days"]) < 1:
        p.append("governance.retention_days must be >= 1")
    if not cfg["admin"]["email"] or "@" not in cfg["admin"]["email"]:
        p.append("admin.email is required")
    if cfg["knowledge"]["default_visibility"] not in ("project", "private"):
        p.append("knowledge.default_visibility must be 'project' or 'private'")
    return p


def load(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"no configuration at {path}; run `nethric-ai setup` first")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from None
    return migrate(raw)


def save(path: Path, data: dict[str, Any]) -> None:
    """Atomic write (temp file + replace) so an interrupted write never corrupts config."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def get_key(cfg: dict[str, Any], dotted: str) -> Any:
    cur: Any = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise ConfigError(f"unknown key {dotted!r}")
        cur = cur[part]
    return cur


def set_key(cfg: dict[str, Any], dotted: str, raw_value: str) -> dict[str, Any]:
    """Set a key, coercing the string to the existing value's type."""
    parts = dotted.split(".")
    if parts[0] in ("schema_version",):
        raise ConfigError(f"{dotted} is managed by the CLI")
    current = get_key(cfg, dotted)
    value: Any
    if isinstance(current, bool):
        if raw_value.lower() not in ("true", "false"):
            raise ConfigError(f"{dotted} expects true or false")
        value = raw_value.lower() == "true"
    elif isinstance(current, int):
        try:
            value = int(raw_value)
        except ValueError:
            raise ConfigError(f"{dotted} expects an integer") from None
    elif isinstance(current, list):
        value = [x.strip() for x in raw_value.split(",") if x.strip()]
    else:
        value = raw_value
    out = copy.deepcopy(cfg)
    node = out
    for part in parts[:-1]:
        node = node[part]
    node[parts[-1]] = value
    return out


# ------------------------------------------------------------------ state
def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"installed_version": None, "previous_version": None, "last_backup": None,
                "first_start_done": False, "history": []}
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data
