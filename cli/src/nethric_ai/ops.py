"""Operations used by several commands: health, backup, restore, support bundles."""

from __future__ import annotations

import hashlib
import http.client
import json
import platform
import ssl
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nethric_ai import __version__
from nethric_ai.paths import Paths
from nethric_ai.runner import Compose, Docker
from nethric_ai.secrets_store import read_env, redact

DB_USER = DB_NAME = "secassess"


class OpError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ health
def probe(paths: Paths, cfg: dict[str, Any], path: str = "/health/ready",
          timeout: float = 5) -> tuple[int, dict[str, Any] | None]:
    n = cfg["network"]
    loopback_ok = ("0.0.0.0", "127.0.0.1")  # noqa: S104 - comparison only, nothing binds here
    host = "127.0.0.1" if n["bind_address"] in loopback_ok else n["bind_address"]
    ctx = ssl.create_default_context()
    if n["tls"] == "self-signed":
        ctx.load_verify_locations(cafile=str(paths.tls_dir / "fullchain.pem"))
    else:
        ctx.check_hostname = False  # loopback probe; the chain is still verified
    conn = http.client.HTTPSConnection(host, int(n["https_port"]), timeout=timeout,
                                       context=ctx)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        body = r.read()
        try:
            return r.status, json.loads(body)
        except json.JSONDecodeError:
            return r.status, None
    except (OSError, http.client.HTTPException):
        return 0, None
    finally:
        conn.close()


def wait_ready(paths: Paths, cfg: dict[str, Any], timeout: float = 300,
               interval: float = 3) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = probe(paths, cfg)
        if status == 200 and body and body.get("status") == "ready":
            return body
        time.sleep(interval)
    return None


# ------------------------------------------------------------------ backup / restore
def db_revision(compose: Compose) -> str | None:
    r = compose("exec", "-T", "postgres", "psql", "-U", DB_USER, "-d", DB_NAME, "-tAc",
                "SELECT version_num FROM alembic_version", timeout=60)
    return r.out.strip() or None if r.ok else None


def backup(paths: Paths, cfg: dict[str, Any], compose: Compose, label: str = "manual",
           dest_dir: Path | None = None) -> dict[str, Any]:
    """pg_dump (custom format) of the running database, plus a manifest with SHA-256."""
    dest_dir = dest_dir or paths.backups
    dest_dir.mkdir(parents=True, exist_ok=True)
    stamp = _now()
    dump = dest_dir / f"nethric-{cfg['version']}-{stamp}-{label}.dump"
    if dump.exists():
        raise OpError(f"{dump} exists; refusing to overwrite")
    r = compose("exec", "-T", "postgres", "pg_dump", "-U", DB_USER, "-d", DB_NAME, "-Fc",
                stdout_file=dump, timeout=1800)
    if not r.ok or dump.stat().st_size == 0:
        dump.unlink(missing_ok=True)
        raise OpError(f"pg_dump failed: {r.err.strip()[:400]}")
    check = compose("exec", "-T", "postgres", "pg_restore", "--list", stdin=dump.read_bytes(),
                    timeout=600)
    if not check.ok:
        raise OpError(f"backup is not a readable archive: {check.err.strip()[:300]}")
    manifest = {
        "file": dump.name, "sha256": sha256_file(dump), "bytes": dump.stat().st_size,
        "created_at": stamp, "product_version": cfg["version"], "label": label,
        "schema_revision": db_revision(compose), "cli_version": __version__,
        "contains_secrets": False,
        "note": "Database only. Keys are NOT included: keep the secrets directory (or your "
                "secret manager) to restore and verify. SHA-256 checks byte integrity only.",
    }
    (dest_dir / (dump.name + ".json")).write_text(json.dumps(manifest, indent=2) + "\n",
                                                  encoding="utf-8")
    return {"path": str(dump), **manifest}


def verify_backup_file(dump: Path) -> dict[str, Any]:
    man_path = dump.with_name(dump.name + ".json")
    if not dump.exists() or not man_path.exists():
        raise OpError(f"backup or manifest missing for {dump}")
    manifest: dict[str, Any] = json.loads(man_path.read_text(encoding="utf-8"))
    actual = sha256_file(dump)
    if actual != manifest["sha256"]:
        raise OpError(f"checksum mismatch for {dump.name}: the file changed since backup")
    return manifest


def restore(paths: Paths, cfg: dict[str, Any], compose: Compose, dump: Path) -> dict[str, Any]:
    """Replace the database with a verified backup. The caller must obtain consent."""
    manifest = verify_backup_file(dump)
    compose("stop", "edge", "backend", timeout=300)
    up = compose("up", "-d", "postgres", timeout=600)
    if not up.ok:
        raise OpError(f"could not start postgres: {up.err.strip()[:300]}")
    for _ in range(60):
        if compose("exec", "-T", "postgres", "pg_isready", "-U", DB_USER, timeout=30).ok:
            break
        time.sleep(2)
    reset = compose("exec", "-T", "postgres", "psql", "-U", DB_USER, "-d", DB_NAME,
                    "-v", "ON_ERROR_STOP=1", "-c",
                    "DROP SCHEMA public CASCADE; CREATE SCHEMA public;", timeout=300)
    if not reset.ok:
        raise OpError(f"could not reset schema: {reset.err.strip()[:300]}")
    r = compose("exec", "-T", "postgres", "pg_restore", "--no-owner", "-U", DB_USER,
                "-d", DB_NAME, "--exit-on-error", stdin=dump.read_bytes(), timeout=1800)
    if not r.ok:
        raise OpError(f"pg_restore failed: {r.err.strip()[:400]}")
    return {"restored": dump.name, "schema_revision": db_revision(compose), **manifest}


def verify_in_container(compose: Compose, paths: Paths, cfg: dict[str, Any]
                        ) -> dict[str, Any]:
    """Run the backend verifier (signed audit chain, schema revision, row counts).

    It prefers the verifier shipped with this CLI's product version, so a deployment that
    runs an older version (e.g. after a rollback) is still verified. It falls back to the
    running version's image.
    """
    from nethric_ai import DEFAULT_PRODUCT_VERSION

    docker = compose.docker
    candidates = [f"{cfg['registry']}/nethric-backend:{v}"
                  for v in dict.fromkeys((DEFAULT_PRODUCT_VERSION, cfg["version"]))]
    last = ""
    for image in candidates:
        if not docker.image_present(image):
            continue
        r = docker.run(["run", "--rm", "--network", f"{compose.project}_data",
                        "--env-file", str(paths.secrets_env),
                        "--env-file", str(paths.compose_dir / "backend.env"),
                        "--read-only", "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges:true",
                        image, "python", "scripts/ops.py", "verify"], timeout=600)
        try:
            start = r.out.index("{")
            data: dict[str, Any] = json.loads(r.out[start:])
            data["verifier_image"] = image
            return data
        except (ValueError, json.JSONDecodeError):
            last = (r.err or r.out).strip()[:300]
    raise OpError("verification unavailable: no local backend image with the verifier "
                  f"({', '.join(candidates)}). {last}")


# ------------------------------------------------------------------ support bundle
def support_bundle(paths: Paths, cfg: dict[str, Any] | None, docker: Docker,
                   compose: Compose | None, doctor: list[dict[str, str]], *,
                   include_logs: bool, out: Path | None = None) -> Path:
    """Local, redacted diagnostics archive. It is never uploaded; the operator decides."""
    paths.bundles.mkdir(parents=True, exist_ok=True)
    out = out or paths.bundles / f"nethric-support-{_now()}.zip"
    secrets = read_env(paths.secrets_env)
    files: dict[str, str] = {
        "README.txt": ("Nethric AI support bundle. Generated locally; nothing was sent.\n"
                       "Secrets were redacted automatically, but REVIEW EVERY FILE before "
                       "sharing.\n"),
        "doctor.json": json.dumps(doctor, indent=2),
        "versions.json": json.dumps({
            "cli": __version__, "python": sys.version.split()[0],
            "platform": platform.platform(), "machine": platform.machine(),
            "docker": docker.server_version() if docker.available else None,
            "compose": docker.compose_version() if docker.available else None,
        }, indent=2),
    }
    if cfg is not None:
        files["config.json"] = json.dumps(cfg, indent=2)
    if paths.state.exists():
        files["state.json"] = paths.state.read_text(encoding="utf-8")
    for name in (".env", "backend.env"):
        p = paths.compose_dir / name
        if p.exists():
            files[f"compose/{name}"] = p.read_text(encoding="utf-8")
    if compose is not None:
        files["compose-ps.json"] = json.dumps(compose.ps(), indent=2)
        if include_logs:
            r = compose("logs", "--no-color", "--tail", "500", timeout=120)
            files["logs.txt"] = r.out + r.err
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, redact(text, secrets))
    return out
