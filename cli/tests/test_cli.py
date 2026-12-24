"""CLI behaviour with a scripted Docker: consent, safety and command wiring."""

from __future__ import annotations

import json
import os
import socket
import zipfile
from pathlib import Path
from typing import Any

import pytest

from nethric_ai import config as cfgmod
from nethric_ai.paths import Paths
from nethric_ai.secrets_store import read_env, redact

from .conftest import PASSWORD, FakeDocker


# ------------------------------------------------------------------ setup
def test_setup_writes_private_config_secrets_tls_and_starts_nothing(
        configured: Path, fake: FakeDocker, run: Any) -> None:
    p = Paths(configured)
    cfg = cfgmod.load(p.config)
    assert cfg["network"]["bind_address"] == "127.0.0.1"  # private by default
    assert cfg["models"]["provider"] == "none" and cfg["embeddings"]["provider"] == "local"
    assert cfg["governance"]["workers_enabled"] is False
    assert cfg["optional_services"] == {"egress": False, "monitoring": False}
    secrets = read_env(p.secrets_env)
    assert len(secrets["SECASSESS_AUDIT_KEY"]) == 64
    assert len({secrets[k] for k in secrets if k.endswith("_KEY")}) == 5  # all distinct
    assert secrets["SECASSESS_BOOTSTRAP_ADMIN_PASSWORD"] == PASSWORD
    assert (p.tls_dir / "fullchain.pem").exists() and (p.compose_dir / "compose.yml").exists()
    backend_env = (p.compose_dir / "backend.env").read_text()
    assert "SECASSESS_ENV=production" in backend_env and PASSWORD not in backend_env
    assert "SECASSESS_CORS_ORIGINS=\n" in backend_env  # same-origin only
    if os.name == "posix":
        assert p.secrets_env.stat().st_mode & 0o777 == 0o600
        assert p.home.stat().st_mode & 0o777 == 0o700
    assert fake.calls == []  # setup never runs docker
    assert "config.json" in str(p.config)


def test_setup_output_never_contains_secrets(home: Path, fake: FakeDocker, run: Any) -> None:
    r = run("setup", "--non-interactive", "--admin-email", "admin@example.org")
    assert r.exit_code == 0
    for v in read_env(Paths(home).secrets_env).values():
        if v:
            assert v not in r.output


def test_setup_refuses_to_overwrite_and_needs_password(home: Path, fake: FakeDocker,
                                                       run: Any, monkeypatch: Any) -> None:
    monkeypatch.delenv("NETHRIC_ADMIN_PASSWORD")
    r = run("setup", "--non-interactive", "--admin-email", "a@example.org")
    assert r.exit_code == 2 and "12 characters" in r.output
    monkeypatch.setenv("NETHRIC_ADMIN_PASSWORD", PASSWORD)
    assert run("setup", "--non-interactive", "--admin-email", "a@example.org").exit_code == 0
    keys = read_env(Paths(home).secrets_env)
    r = run("setup", "--non-interactive", "--admin-email", "a@example.org")
    assert r.exit_code == 2 and "Already set up" in r.output
    assert read_env(Paths(home).secrets_env) == keys  # secrets untouched


def test_external_provider_needs_allow_list_and_egress(home: Path, fake: FakeDocker,
                                                        run: Any, tmp_path: Path) -> None:
    ans = tmp_path / "a.json"
    ans.write_text(json.dumps({"models": {"provider": "anthropic"}}))
    r = run("setup", "--non-interactive", "--admin-email", "a@example.org", "--answers",
            str(ans))
    # The wizard default supplies the provider's host and turns on the egress proxy.
    assert r.exit_code == 0, r.output
    cfg = cfgmod.load(Paths(home).config)
    assert cfg["models"]["allowed_egress_hosts"] == ["api.anthropic.com"]
    assert cfg["optional_services"]["egress"] is True
    assert "api.anthropic.com" in (Paths(home).compose_dir / "squid.conf").read_text()


# ------------------------------------------------------------------ doctor
def test_doctor_reports_missing_docker_without_installing(configured: Path, run: Any,
                                                          monkeypatch: Any) -> None:
    from nethric_ai import cli as climod

    missing = FakeDocker(installed=False)
    monkeypatch.setattr(climod, "Docker", lambda: missing)
    r = run("doctor")
    assert r.exit_code == 2
    assert "docker CLI not found" in r.output and "never installs" in r.output
    assert missing.calls == []


def test_doctor_reports_stopped_daemon(configured: Path, run: Any, monkeypatch: Any) -> None:
    from nethric_ai import cli as climod

    monkeypatch.setattr(climod, "Docker", lambda: FakeDocker(daemon=False))
    r = run("doctor")
    assert r.exit_code == 2 and "daemon not reachable" in r.output


def test_port_conflict_is_detected_before_anything_starts(configured: Path, fake: FakeDocker,
                                                           run: Any) -> None:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        assert run("config", "set", "network.https_port", str(port)).exit_code == 0
        r = run("doctor")
        assert r.exit_code == 2 and f"127.0.0.1:{port} is already in use" in r.output
        r = run("start", "--yes")
        assert r.exit_code == 2 and "already in use" in r.output
        assert not any("up" in a for a in fake.calls if a[0] == "compose")
    finally:
        s.close()


# ------------------------------------------------------------------ start / consent
def test_start_downloads_only_with_consent(configured: Path, fake: FakeDocker,
                                           run: Any) -> None:
    r = run("start")  # CliRunner stdin is not a TTY and no --yes
    assert r.exit_code == 3 and "consent not given" in r.output
    assert not any(a[0] == "pull" for a in fake.calls)
    assert not any("up" in a for a in fake.calls if a[0] == "compose")
    r = run("start", "--yes")
    assert r.exit_code == 0, r.output
    assert any(a[0] == "pull" for a in fake.calls)
    up = [a for a in fake.calls if a[0] == "compose" and "up" in a]
    assert up and "--profile" not in up[0]  # no optional services unless chosen
    state = cfgmod.load_state(Paths(configured).state)
    assert state["installed_version"] == "0.10.0" and state["first_start_done"]
    # The bootstrap password is removed once the admin exists.
    assert read_env(Paths(configured).secrets_env)["SECASSESS_BOOTSTRAP_ADMIN_PASSWORD"] == ""


def test_start_without_downloads_when_images_present(configured: Path, fake: FakeDocker,
                                                     run: Any) -> None:
    cfg = cfgmod.load(Paths(configured).config)
    from nethric_ai import render

    fake.images |= set(render.images(cfg))
    r = run("start")  # no consent needed: nothing to download
    assert r.exit_code == 0, r.output
    assert not any(a[0] == "pull" for a in fake.calls)


def test_demo_is_a_separate_project(configured: Path, fake: FakeDocker, run: Any) -> None:
    r = run("start", "--demo", "--yes")
    assert r.exit_code == 0, r.output
    up = next(a for a in fake.calls if a[0] == "compose" and "up" in a)
    assert "nethric-demo" in up and "demo.compose.yml" in " ".join(up)
    assert not any("compose.yml" == Path(x).name for x in up)


# ------------------------------------------------------------------ update / rollback
def test_update_requires_running_backup_first_and_refuses_downgrade(
        configured: Path, fake: FakeDocker, run: Any) -> None:
    assert run("update", "--to", "0.11.0", "--yes").exit_code == 2  # not running
    assert run("start", "--yes").exit_code == 0
    r = run("update", "--to", "0.9.0", "--yes")
    assert r.exit_code == 2 and "rollback" in r.output
    fake.calls.clear()
    r = run("update", "--to", "0.11.0")
    assert r.exit_code == 3  # needs consent
    r = run("update", "--to", "0.11.0", "--yes")
    assert r.exit_code == 0, r.output
    verbs = fake.compose_verbs()
    dump = next(i for i, v in enumerate(verbs) if "pg_dump" in v)
    up = next(i for i, v in enumerate(verbs) if v.startswith("up"))
    pulls = [i for i, a in enumerate(fake.calls) if a[0] == "pull"]
    assert dump < up  # backup before anything changes
    assert all(fake.calls.index(fake.calls[p]) > 0 for p in pulls)
    state = cfgmod.load_state(Paths(configured).state)
    assert state["previous_version"] == "0.10.0" and state["installed_version"] == "0.11.0"
    assert Path(state["last_update_backup"]).exists()
    assert cfgmod.load(Paths(configured).config)["version"] == "0.11.0"


def test_rollback_needs_destructive_consent_and_restores(configured: Path, fake: FakeDocker,
                                                         run: Any) -> None:
    assert run("start", "--yes").exit_code == 0
    assert run("update", "--to", "0.11.0", "--yes").exit_code == 0
    r = run("update", "--rollback")
    assert r.exit_code == 3
    fake.calls.clear()
    r = run("update", "--rollback", "--yes")
    assert r.exit_code == 0, r.output
    verbs = " | ".join(fake.compose_verbs())
    assert "DROP SCHEMA" in " ".join(" ".join(a) for a in fake.calls)
    assert "pg_restore" in verbs
    assert cfgmod.load(Paths(configured).config)["version"] == "0.10.0"
    assert cfgmod.load_state(Paths(configured).state)["installed_version"] == "0.10.0"


def test_restore_rejects_tampered_backup(configured: Path, fake: FakeDocker, run: Any) -> None:
    assert run("start", "--yes").exit_code == 0
    r = run("backup")
    assert r.exit_code == 0, r.output
    bk = Path(json.loads(r.output)["path"])
    bk.write_bytes(bk.read_bytes() + b"tamper")
    r = run("restore", str(bk), "--yes")
    assert r.exit_code == 1 and "checksum mismatch" in r.output


# ------------------------------------------------------------------ config / bundle / uninstall
def test_config_set_validates_and_protects_version(configured: Path, run: Any) -> None:
    assert run("config", "set", "network.https_port", "nope").exit_code == 2
    https = str(cfgmod.load(Paths(configured).config)["network"]["https_port"])
    assert run("config", "set", "network.http_port", https).exit_code == 2  # same as https
    assert run("config", "set", "version", "9.9.9").exit_code == 2
    assert run("config", "set", "governance.session_hours", "4").exit_code == 0
    assert run("config", "get", "governance.session_hours").output.strip() == "4"
    assert "SECASSESS_SESSION_HOURS=4" in (Paths(configured).compose_dir /
                                          "backend.env").read_text()


def test_support_bundle_is_local_and_redacted(configured: Path, fake: FakeDocker,
                                              run: Any) -> None:
    secret = read_env(Paths(configured).secrets_env)["SECASSESS_AUDIT_KEY"]
    fake.responders.append(lambda a: __import__("nethric_ai.runner").runner.Result(
        0, f"backend | key={secret} Bearer abcdefghijkl12345\n", "") if "logs" in a else None)
    r = run("support-bundle", "--include-logs")
    assert r.exit_code == 0 and "Nothing was sent" in r.output
    zpath = Path(r.output.split("Wrote ")[1].split("\n")[0])
    with zipfile.ZipFile(zpath) as z:
        blob = "\n".join(z.read(n).decode() for n in z.namelist())
    assert secret not in blob and "abcdefghijkl12345" not in blob
    assert "logs.txt" in zipfile.ZipFile(zpath).namelist()


def test_uninstall_keeps_data_unless_purged_with_consent(configured: Path, fake: FakeDocker,
                                                         run: Any) -> None:
    p = Paths(configured)
    assert run("start", "--yes").exit_code == 0
    assert run("backup").exit_code == 0
    r = run("uninstall", "--yes")
    assert r.exit_code == 0
    down = [a for a in fake.calls if a[0] == "compose" and "down" in a][-1]
    assert "--volumes" not in down
    assert p.config.exists() and p.secrets_env.exists() and any(p.backups.iterdir())
    r = run("uninstall", "--purge-data")
    assert r.exit_code == 3 and p.config.exists()  # no consent, nothing deleted
    r = run("uninstall", "--purge-data", "--yes")
    assert r.exit_code == 0
    assert "--volumes" in [a for a in fake.calls if a[0] == "compose" and "down" in a][-1]
    assert not p.config.exists() and not p.secrets_env.exists()
    assert any(p.backups.iterdir())  # backups survive unless --purge-backups


def test_redaction_patterns() -> None:
    text = ("SECASSESS_AUDIT_KEY=abc123abc123\nDATABASE_URL=postgresql+psycopg://u:"
            "s3cr3tpw@postgres:5432/db\nAuthorization: Bearer tokentokentoken\n")
    out = redact(text)
    for s in ("abc123abc123", "s3cr3tpw", "tokentokentoken"):
        assert s not in out


def test_config_migration_refuses_newer_schema(tmp_path: Path) -> None:
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"schema_version": 99}))
    with pytest.raises(cfgmod.ConfigError, match="newer"):
        cfgmod.load(p)
    p.write_text(json.dumps({"schema_version": 1, "admin": {"email": "x@y.z"}}))
    cfg = cfgmod.load(p)
    assert cfg["network"]["bind_address"] == "127.0.0.1"  # defaults filled in


def test_docker_timeouts_become_errors_not_tracebacks(monkeypatch: Any) -> None:
    import subprocess

    from nethric_ai.runner import Docker

    def slow(*a: Any, **k: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="docker", timeout=1)

    monkeypatch.setattr(subprocess, "run", slow)
    d = Docker(binary="docker")
    r = d.run(["compose", "version"], timeout=1)
    assert r.code == 124 and "timed out" in r.err
    assert d.compose_version() is None and d.server_version() is None


def test_http_redirect_keeps_the_https_port(configured: Path, run: Any) -> None:
    p = Paths(configured)
    port = cfgmod.load(p.config)["network"]["https_port"]
    inc = (p.compose_dir / "edge-redirect.inc").read_text()
    assert f"return 308 https://$host:{port}$request_uri;" in inc
    assert run("config", "set", "network.https_port", "443").exit_code == 0
    assert "return 308 https://$host$request_uri;" in (p.compose_dir / "edge-redirect.inc"
                                                       ).read_text()
