"""Run the evaluation suites, compare with thresholds and write a reproducible record.

    uv run python -m evals.run                    # all suites
    uv run python -m evals.run --suite retrieval  # one suite
    uv run python -m evals.run --out evals/results

Exit status is 1 when any *mandatory* gate fails. Results record the environment, the
command and the exact fixtures, so a run is only comparable with runs in an equivalent
controlled environment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import time
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

import yaml

from .suites import SUITES

HERE = Path(__file__).resolve().parent
OPS = {"==": lambda a, b: a == b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b}


def _env() -> dict[str, Any]:
    root = HERE.parent
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True,  # noqa: S607
                                text=True, check=False).stdout.strip() or None
        dirty = bool(subprocess.run(["git", "status", "--porcelain"], cwd=root,  # noqa: S607
                                    capture_output=True, text=True, check=False).stdout.strip())
    except OSError:
        commit, dirty = None, None
    fixtures = [root / "src/secassess/labs/demo_fixture.py",
                root / "src/secassess/labs/demo_fixture_exports.py",
                root / "src/secassess/coverage/catalog/baseline.yaml",
                root / "tests/phase4_heldout.py", root / "tests/phase5_support.py"]
    return {
        "python": sys.version.split()[0], "platform": platform.platform(),
        "git_commit": commit, "git_dirty": dirty,
        "packages": {p: metadata.version(p) for p in (
            "secassess", "fastapi", "sqlalchemy", "langgraph", "pydantic", "python-docx")},
        "fixtures_sha256": {f.name: hashlib.sha256(f.read_bytes()).hexdigest()[:16]
                            for f in fixtures if f.exists()},
        "browser_driver": "in-process FakeDriver (deterministic)",
        "llm": "none (rule-based agents)",
    }


def evaluate(metrics: dict[str, Any], gates: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for name, g in gates.items():
        value = metrics.get(name)
        passed = value is not None and OPS[g["op"]](value, g["value"])
        rows.append({"metric": name, "value": value, "op": g["op"], "threshold": g["value"],
                     "mandatory": g["mandatory"], "passed": passed,
                     "status": "PASS" if passed else ("FAIL" if value is not None
                                                      else "NOT MEASURED")})
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", action="append", choices=sorted(SUITES))
    ap.add_argument("--out", type=Path, default=HERE / "results")
    args = ap.parse_args()
    cfg = yaml.safe_load((HERE / "thresholds.yaml").read_text())
    selected = args.suite or list(SUITES)
    metrics: dict[str, Any] = {}
    timings: dict[str, float] = {}
    for name in selected:
        t0 = time.perf_counter()
        print(f"[eval] {name} ...", flush=True)
        metrics.update(SUITES[name]())
        timings[name] = round(time.perf_counter() - t0, 2)
    gates = {k: v for k, v in cfg["gates"].items() if args.suite is None or k in metrics}
    rows = evaluate(metrics, gates)
    mandatory_fail = [r for r in rows if r["mandatory"] and not r["passed"]]
    record = {
        "generated_at": datetime.now(UTC).isoformat(),
        "command": " ".join(["python -m evals.run", *sys.argv[1:]]),
        "environment": _env(), "suites": selected, "suite_seconds": timings,
        "thresholds_owner_confirmed": bool(cfg.get("owner_confirmed")),
        "thresholds_confirmed_on": cfg.get("confirmed_on"),
        "metrics": metrics, "gates": rows,
        "mandatory_gates_passed": not mandatory_fail,
        "comparability": "Valid only against runs in an equivalent controlled environment "
                         "(same fixtures, driver, hardware class). No external benchmark "
                         "or superiority claim is implied.",
    }
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = args.out / f"eval-{stamp}.json"
    path.write_text(json.dumps(record, indent=2, default=str))
    width = max(len(r["metric"]) for r in rows) if rows else 10
    for r in rows:
        flag = "M" if r["mandatory"] else " "
        print(f"  [{r['status']:>12}] {flag} {r['metric']:<{width}} {r['value']!s:>10} "
              f"{r['op']} {r['threshold']}")
    print(f"thresholds owner-confirmed: {record['thresholds_owner_confirmed']}")
    print(f"mandatory gates passed: {record['mandatory_gates_passed']}  -> {path}")
    return 0 if not mandatory_fail else 1


if __name__ == "__main__":
    sys.exit(main())
