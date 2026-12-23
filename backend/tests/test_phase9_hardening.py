"""Phase 9: authentication, session, deployment, audit, kill-switch and operations hardening."""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from secassess.api.app import create_app
from secassess.api.platform import build_platform
from secassess.contracts.audit import AuditAction
from secassess.models.adapters import ModelError, _validate_base_url
from secassess.ops.maintenance import (
    backup_sqlite,
    export_audit,
    operator,
    purge_evidence_bytes,
    release_kill_switch,
    verify_database,
)
from secassess.security import egress
from secassess.security.deployment import DeploymentSettings, ProductionConfigError
from secassess.security.keys import SigningKey

from .auth_support import register_user

KEYS = ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
        "SECASSESS_AUTH_KEY", "SECASSESS_MASTER_KEY")


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in KEYS:
        monkeypatch.setenv(k, secrets.token_hex(32))
    yield
    egress.configure(DeploymentSettings())


def _client(tmp: Path, **settings: Any) -> tuple[Any, TestClient]:
    dep = DeploymentSettings(**settings)
    plat = build_platform(database_url=f"sqlite:///{(tmp / 'h.db').as_posix()}", deployment=dep)
    return plat, TestClient(create_app(platform=plat))


def _login(c: TestClient, email: str, pw: str = "StrongPass123!") -> Any:
    return c.post("/api/v1/auth/login", json={"email": email, "password": pw})


# ------------------------------------------------------------------ accounts and sessions
def test_registration_closed_after_bootstrap(tmp_path: Path, keys: None) -> None:
    _p, c = _client(tmp_path)
    admin_user, admin = register_user(c, "admin@example.com")
    assert "admin" in admin_user["roles"]
    r = c.post("/api/v1/auth/register", json={"email": "eve@example.com", "display_name": "eve",
                                              "password": "StrongPass123!"})
    assert r.status_code == 403
    _u, bob = register_user(c, "bob@example.com")
    # Only admins create accounts; weak passwords are refused.
    r = c.post("/api/v1/admin/users", headers=bob, json={
        "email": "x@example.com", "display_name": "x", "password": "StrongPass123!",
        "roles": ["admin"]})
    assert r.status_code == 403
    r = c.post("/api/v1/admin/users", headers=admin, json={
        "email": "y@example.com", "display_name": "y", "password": "short", "roles": ["analyst"]})
    assert r.status_code == 422


def test_self_registration_only_when_explicitly_enabled(tmp_path: Path, keys: None) -> None:
    _p, c = _client(tmp_path, self_registration=True)
    register_user(c, "admin@example.com")
    r = c.post("/api/v1/auth/register", json={"email": "eve@example.com", "display_name": "eve",
                                              "password": "StrongPass123!"})
    assert r.status_code == 201 and r.json()["user"]["roles"] == ["analyst"]


def test_login_throttling_blocks_guessing_and_is_audited(tmp_path: Path, keys: None) -> None:
    plat, c = _client(tmp_path, login_max_failures=3)
    register_user(c, "admin@example.com")
    for _ in range(3):
        assert _login(c, "admin@example.com", "wrong-password!").status_code == 401
    # Even the correct password is refused while the account is throttled.
    assert _login(c, "admin@example.com").status_code == 429
    outcomes = [e.outcome for e in plat.audit_log.events() if e.action is AuditAction.AUTH_EVENT]
    assert outcomes.count("login_failed") == 3 and "login_throttled" in outcomes
    assert all("wrong-password" not in str(e.details) for e in plat.audit_log.events())


def test_logout_revokes_token_server_side(tmp_path: Path, keys: None) -> None:
    _p, c = _client(tmp_path)
    _u, admin = register_user(c, "admin@example.com")
    assert c.get("/api/v1/auth/me", headers=admin).status_code == 200
    assert c.post("/api/v1/auth/logout", headers=admin).status_code == 200
    assert c.get("/api/v1/auth/me", headers=admin).status_code == 401  # replay refused


def test_deactivation_and_session_revocation(tmp_path: Path, keys: None) -> None:
    _p, c = _client(tmp_path)
    _a, admin = register_user(c, "admin@example.com")
    bob_user, bob = register_user(c, "bob@example.com")
    assert c.post(f"/api/v1/admin/users/{bob_user['id']}/revoke-sessions",
                  headers=admin).status_code == 200
    assert c.get("/api/v1/auth/me", headers=bob).status_code == 401
    bob2 = {"Authorization": "Bearer " + _login(c, "bob@example.com").json()["access_token"]}
    assert c.get("/api/v1/auth/me", headers=bob2).status_code == 200  # fresh sign-in works
    assert c.post(f"/api/v1/admin/users/{bob_user['id']}/active", headers=admin,
                  json={"active": False}).status_code == 200
    assert c.get("/api/v1/auth/me", headers=bob2).status_code == 401
    assert _login(c, "bob@example.com").status_code == 401
    admin_id = c.get("/api/v1/auth/me", headers=admin).json()["id"]
    assert c.post(f"/api/v1/admin/users/{admin_id}/active", headers=admin,
                  json={"active": False}).status_code == 403  # never self-deactivate


def test_security_headers_and_cookie_flags(tmp_path: Path, keys: None) -> None:
    _p, c = _client(tmp_path, cookie_secure=True, hsts=True)
    r = c.post("/api/v1/auth/register", json={"email": "admin@example.com",
                                              "display_name": "a", "password": "StrongPass123!"})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    h = c.get("/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["strict-transport-security"].startswith("max-age=")
    assert c.get("/api/v1/auth/status").headers["cache-control"] == "no-store"


# ------------------------------------------------------------------ deployment guard
def test_production_guard_fails_closed(tmp_path: Path) -> None:
    unsafe = DeploymentSettings(profile="production", database_url="sqlite:///x.db",
                                self_registration=True, cookie_secure=False,
                                cors_origins=("http://localhost:5173",),
                                env_keys_present={k: False for k in KEYS})
    problems = unsafe.production_problems()
    for needle in ("missing persistent keys", "PostgreSQL", "self-registration", "Secure",
                   "localhost"):
        assert any(needle in p for p in problems), (needle, problems)
    with pytest.raises(ProductionConfigError):
        build_platform(database_url=f"sqlite:///{(tmp_path / 'p.db').as_posix()}",
                       deployment=unsafe)
    assert not (tmp_path / "p.db").exists()  # refused before touching storage
    safe = DeploymentSettings(
        profile="production", database_url="postgresql+psycopg://svc:pw@db:5432/secassess",
        cookie_secure=True, cors_origins=("https://nethric.example.internal",),
        env_keys_present={k: True for k in KEYS})
    assert safe.production_problems() == []


def test_external_egress_requires_allow_list_in_production() -> None:
    prod = DeploymentSettings(profile="production", allowed_egress_hosts=("api.anthropic.com",))
    egress.configure(prod)
    try:
        assert _validate_base_url("https://api.anthropic.com/v1")
        assert _validate_base_url("http://127.0.0.1:11434")  # loopback always allowed
        with pytest.raises(ModelError):
            _validate_base_url("https://exfil.example.net/v1")
        with pytest.raises(egress.EgressDeniedError):
            egress.require_external_allowed("https://telemetry.example.org", "trace export")
    finally:
        egress.configure(DeploymentSettings())


# ------------------------------------------------------------------ audit and kill switch
def test_audit_log_is_append_only_in_the_database(tmp_path: Path, keys: None) -> None:
    plat, c = _client(tmp_path)
    register_user(c, "admin@example.com")
    with plat.db.engine.connect() as conn:
        for stmt in ("UPDATE audit_events SET outcome='x'", "DELETE FROM audit_events"):
            with pytest.raises(DBAPIError, match="append-only"):
                conn.execute(text(stmt))
    assert plat.audit_log.verify_all() == []


def test_kill_switch_engages_persists_and_needs_offline_release(tmp_path: Path,
                                                                keys: None) -> None:
    _plat, c = _client(tmp_path)
    _a, admin = register_user(c, "admin@example.com")
    _b, bob = register_user(c, "bob@example.com")
    assert c.post("/api/v1/admin/kill-switch", headers=bob,
                  json={"reason": "not an admin"}).status_code == 403
    assert c.post("/api/v1/admin/kill-switch", headers=admin,
                  json={"reason": "incident drill"}).status_code == 200
    assert c.get("/api/v1/policy/status").json()["kill_switch"] is True
    plat2, _c2 = _client(tmp_path)  # restart: still engaged
    assert plat2.core.cancellation.killed
    release_kill_switch(plat2.audit_log, operator("alice"), "drill complete")
    plat3, _ = _client(tmp_path)
    assert not plat3.core.cancellation.killed
    with pytest.raises(RuntimeError):
        release_kill_switch(plat3.audit_log, operator("alice"), "again")
    assert plat3.audit_log.verify_all() == []


def test_metrics_disabled_without_token_and_free_of_identifiers(tmp_path: Path,
                                                                keys: None) -> None:
    _p, c = _client(tmp_path)
    assert c.get("/metrics").status_code == 404
    _p2, c2 = _client(tmp_path, metrics_token="m-token-123")
    _u, admin = register_user(c2, "admin@example.com")
    pid = c2.post("/api/v1/projects", headers=admin, json={"name": "P"}).json()["id"]
    c2.get(f"/api/v1/projects/{pid}", headers=admin)
    assert c2.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 404
    body = c2.get("/metrics", headers={"Authorization": "Bearer m-token-123"}).text
    assert "secassess_http_requests_total" in body and "secassess_kill_switch_engaged 0" in body
    assert pid not in body and "admin@example.com" not in body


# ------------------------------------------------------------------ operations
def test_backup_restore_verifies_chain_and_detects_tampering(tmp_path: Path,
                                                             keys: None) -> None:
    plat, c = _client(tmp_path)
    _u, admin = register_user(c, "admin@example.com")
    c.post("/api/v1/projects", headers=admin, json={"name": "P"})
    dest = tmp_path / "backup" / "b.sqlite"
    out = backup_sqlite(f"sqlite:///{(tmp_path / 'h.db').as_posix()}", dest)
    assert out["integrity_check"] == "ok"
    with pytest.raises(FileExistsError):
        backup_sqlite(f"sqlite:///{(tmp_path / 'h.db').as_posix()}", dest)
    key = SigningKey.from_env("svc.audit", "SECASSESS_AUDIT_KEY")
    v = verify_database(f"sqlite:///{dest.as_posix()}", key)
    assert v["audit_chain_ok"] and v["rows"]["projects"] == 1
    assert v["audit_events"] == plat.audit_log.count()
    # A backup verified with the wrong key (or a forged chain) fails.
    bad = verify_database(f"sqlite:///{dest.as_posix()}", SigningKey.generate("svc.audit"))
    assert not bad["audit_chain_ok"]
    exp = export_audit(plat.audit_log, tmp_path / "audit.jsonl")
    assert exp["chain_ok"] and exp["events"] == plat.audit_log.count()


def test_retention_purges_bytes_keeps_metadata_and_audits(tmp_path: Path, keys: None) -> None:
    from secassess.storage.orm import EvidenceBlobRow, EvidenceRow, ProjectRow

    plat, c = _client(tmp_path)
    _u, admin = register_user(c, "admin@example.com")
    pid = c.post("/api/v1/projects", headers=admin, json={"name": "P"}).json()["id"]
    from datetime import UTC, datetime, timedelta

    old = datetime.now(UTC) - timedelta(days=400)
    with plat.db.session() as s:
        assert s.get(ProjectRow, pid) is not None
        s.add(EvidenceBlobRow(key=f"{pid}/{'a' * 64}", project_id=pid, size_bytes=3,
                              data=b"old", created_at=old))
        s.add(EvidenceBlobRow(key=f"{pid}/{'b' * 64}", project_id=pid, size_bytes=3,
                              data=b"new", created_at=datetime.now(UTC)))
        s.add(EvidenceRow(id="evd_old", project_id=pid, engagement_id="e", sha256="a" * 64,
                          record_json={}, created_at=old))
    dry = purge_evidence_bytes(plat.db, plat.audit_log, older_than_days=365,
                               actor=operator("alice"))
    assert dry["dry_run"] and dry["blobs"] == 1
    out = purge_evidence_bytes(plat.db, plat.audit_log, older_than_days=365,
                               actor=operator("alice"), dry_run=False)
    assert out["blobs"] == 1
    with plat.db.session() as s:
        assert s.get(EvidenceBlobRow, f"{pid}/{'a' * 64}") is None
        assert s.get(EvidenceBlobRow, f"{pid}/{'b' * 64}") is not None
        assert s.get(EvidenceRow, "evd_old") is not None  # metadata and hash kept
    purged = [e for e in plat.audit_log.events() if e.action is AuditAction.EVIDENCE_PURGED]
    assert purged and purged[-1].details["sha256"] == ["a" * 64]
    assert plat.audit_log.verify_all() == []
