"""Backup, restore verification, evidence retention and audit export (Phase 9, ADR-053).

Everything here runs as an explicit operator action. It is audited with the operator's
principal, and it never weakens the append-only audit log: retention deletes evidence
*bytes* only and keeps each item's metadata, SHA-256 and the audit trail.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, inspect, select, table, text

from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind
from secassess.security.keys import SigningKey
from secassess.storage.audit_sink import DatabaseAuditLog
from secassess.storage.db import Database, create_database
from secassess.storage.orm import EvidenceBlobRow, EvidenceRow

OPERATOR_KIND = PrincipalKind.HUMAN


def operator(name: str) -> Principal:
    return Principal(id=f"operator:{name}", kind=OPERATOR_KIND, roles=frozenset())


def sqlite_path(url: str) -> Path:
    if not url.startswith("sqlite:///"):
        raise ValueError("online backup here supports SQLite; use pg_dump for PostgreSQL")
    return Path(url.removeprefix("sqlite:///"))


def backup_sqlite(database_url: str, dest: Path) -> dict[str, Any]:
    """Consistent online copy using SQLite's backup API (safe while the service runs)."""
    src_path = sqlite_path(database_url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise FileExistsError(f"refusing to overwrite existing backup {dest}")
    with sqlite3.connect(src_path) as src, sqlite3.connect(dest) as dst:
        src.backup(dst)
    with sqlite3.connect(dest) as chk:
        ok = chk.execute("PRAGMA integrity_check").fetchone()[0]
    return {"source": str(src_path), "backup": str(dest), "integrity_check": ok,
            "bytes": dest.stat().st_size}


def verify_database(database_url: str, audit_key: SigningKey) -> dict[str, Any]:
    """Open a database (e.g. a restored backup) read-only in spirit and verify it:
    the schema revision, row counts per table and the signed audit chain."""
    db = create_database(database_url, create_tables=False)
    try:
        insp = inspect(db.engine)
        tables = sorted(insp.get_table_names())
        counts: dict[str, int] = {}
        with db.engine.connect() as conn:
            for t in tables:
                # table() quotes the identifier: a crafted name in a restored backup
                # cannot break out of the statement.
                counts[t] = int(conn.execute(select(func.count()).select_from(table(t)))
                                .scalar_one())
            revision = (conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
                        if "alembic_version" in tables else None)
        log = DatabaseAuditLog(db, audit_key)
        problems = log.verify_all() if "audit_events" in tables else ["audit_events missing"]
        return {"revision": revision, "tables": len(tables), "rows": counts,
                "audit_events": counts.get("audit_events", 0),
                "audit_chain_ok": not problems, "audit_problems": problems[:20],
                "note": "Hash chain verifies tamper-evidence of the log, not event truth."}
    finally:
        db.dispose()


def purge_evidence_bytes(db: Database, audit: DatabaseAuditLog, *, older_than_days: int,
                         actor: Principal, project_id: str | None = None,
                         dry_run: bool = True) -> dict[str, Any]:
    """Retention: delete stored evidence *bytes* older than the cut-off.

    Evidence metadata, SHA-256 and every audit event remain. Later integrity checks on a
    purged item report it as missing; they never report it as verified.
    """
    if older_than_days < 1:
        raise ValueError("older_than_days must be >= 1")
    cutoff = datetime.now(UTC) - timedelta(days=older_than_days)
    with db.session() as s:
        q = select(EvidenceBlobRow.key, EvidenceBlobRow.project_id,
                   EvidenceBlobRow.size_bytes).where(EvidenceBlobRow.created_at < cutoff)
        if project_id:
            q = q.where(EvidenceBlobRow.project_id == project_id)
        rows = s.execute(q).all()
    by_project: dict[str, list[str]] = {}
    total = 0
    for key, pid, size in rows:
        by_project.setdefault(pid, []).append(key)
        total += int(size)
    if not dry_run:
        for pid, keys in by_project.items():
            # Audit first: if the audit log is unavailable, nothing is deleted.
            audit.append(actor=actor, action=AuditAction.EVIDENCE_PURGED, outcome="purged",
                         project_id=pid, details={
                             "blobs": len(keys), "older_than_days": older_than_days,
                             "sha256": sorted(k.split("/", 1)[-1] for k in keys)[:500]})
            with db.session() as s:
                s.execute(delete(EvidenceBlobRow).where(EvidenceBlobRow.key.in_(keys)))
    return {"dry_run": dry_run, "cutoff": cutoff.isoformat(), "blobs": len(rows),
            "bytes": total, "projects": {p: len(k) for p, k in by_project.items()}}


def evidence_stats(db: Database) -> dict[str, int]:
    with db.session() as s:
        return {"evidence_items": int(s.execute(select(func.count()).select_from(EvidenceRow))
                                      .scalar_one()),
                "evidence_blobs": int(s.execute(select(func.count())
                                                .select_from(EvidenceBlobRow)).scalar_one())}


def export_audit(audit: DatabaseAuditLog, dest: Path,
                 project_id: str | None = None) -> dict[str, Any]:
    """JSON Lines export of the signed chain plus a verification summary."""
    events: Iterable[Any] = audit.events(project_id=project_id)
    problems = audit.verify_all()
    dest.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    last = None
    with dest.open("w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e.model_dump(mode="json"), sort_keys=True) + "\n")
            n += 1
            last = e
    return {"file": str(dest), "events": n, "head_hash": last.hash if last else None,
            "chain_ok": not problems, "problems": problems[:20]}


def release_kill_switch(audit: DatabaseAuditLog, actor: Principal, reason: str) -> None:
    """Record the operator's release. Run only while the service is stopped; the next
    start no longer engages the kill switch."""
    last = audit.latest(AuditAction.KILL_SWITCH)
    if last is None or last.outcome != "engaged":
        raise RuntimeError("kill switch is not engaged")
    if len(reason.strip()) < 5:
        raise ValueError("a release reason is required")
    audit.append(actor=actor, action=AuditAction.KILL_SWITCH, outcome="released",
                 details={"reason": reason, "engaged_event": last.event_id})
