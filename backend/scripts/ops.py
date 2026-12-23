"""Operator CLI for a secassess / Nethric AI deployment (Phase 9).

    uv run python scripts/ops.py check-config                     # production guard
    uv run python scripts/ops.py backup --dest backups/db-2026-12-23.sqlite
    uv run python scripts/ops.py verify --database-url sqlite:///backups/db.sqlite
    uv run python scripts/ops.py audit-export --dest exports/audit.jsonl [--project ID]
    uv run python scripts/ops.py retention --days 365 [--project ID] [--apply]
    uv run python scripts/ops.py kill-switch-release --operator alice --reason "..."

DATABASE_URL and the SECASSESS_*_KEY variables are read from the environment exactly as
the service reads them. Every mutating command is audited under ``operator:<name>``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from secassess.ops.maintenance import (
    backup_sqlite,
    evidence_stats,
    export_audit,
    operator,
    purge_evidence_bytes,
    release_kill_switch,
    verify_database,
)
from secassess.security.deployment import DeploymentSettings
from secassess.security.keys import SigningKey
from secassess.storage.audit_sink import DatabaseAuditLog
from secassess.storage.db import create_database


def _url(args: argparse.Namespace) -> str:
    url = getattr(args, "database_url", None) or os.environ.get("DATABASE_URL", "")
    if not url:
        raise SystemExit("DATABASE_URL is not set")
    return str(url)


def _audit_key() -> SigningKey:
    if not os.environ.get("SECASSESS_AUDIT_KEY"):
        raise SystemExit("SECASSESS_AUDIT_KEY is required to verify or extend the audit chain")
    return SigningKey.from_env("svc.audit", "SECASSESS_AUDIT_KEY")


def main() -> int:
    ap = argparse.ArgumentParser(description="secassess operator CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config")
    b = sub.add_parser("backup")
    b.add_argument("--dest", type=Path, required=True)
    v = sub.add_parser("verify")
    v.add_argument("--database-url")
    e = sub.add_parser("audit-export")
    e.add_argument("--dest", type=Path, required=True)
    e.add_argument("--project")
    r = sub.add_parser("retention")
    r.add_argument("--days", type=int, required=True)
    r.add_argument("--project")
    r.add_argument("--operator", default=os.environ.get("USERNAME") or "operator")
    r.add_argument("--apply", action="store_true", help="delete (default is a dry run)")
    k = sub.add_parser("kill-switch-release")
    k.add_argument("--operator", required=True)
    k.add_argument("--reason", required=True)
    args = ap.parse_args()

    if args.cmd == "check-config":
        s = DeploymentSettings.from_env()
        problems = s.production_problems()
        print(json.dumps({"profile": s.profile, "problems": problems}, indent=2))
        return 1 if problems else 0
    if args.cmd == "backup":
        print(json.dumps(backup_sqlite(_url(args), args.dest), indent=2))
        return 0
    if args.cmd == "verify":
        out = verify_database(_url(args), _audit_key())
        print(json.dumps(out, indent=2, default=str))
        return 0 if out["audit_chain_ok"] else 1
    db = create_database(_url(args), create_tables=False)
    audit = DatabaseAuditLog(db, _audit_key())
    if args.cmd == "audit-export":
        out = export_audit(audit, args.dest, args.project)
        print(json.dumps(out, indent=2))
        return 0 if out["chain_ok"] else 1
    if args.cmd == "retention":
        print(json.dumps({"before": evidence_stats(db), **purge_evidence_bytes(
            db, audit, older_than_days=args.days, actor=operator(args.operator),
            project_id=args.project, dry_run=not args.apply)}, indent=2))
        return 0
    if args.cmd == "kill-switch-release":
        release_kill_switch(audit, operator(args.operator), args.reason)
        print("kill switch released; start the service to resume")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
