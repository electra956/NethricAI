"""Nethric AI demo lab: clean-start, end-to-end demonstration on the isolated lab fixture.

    uv sync --extra browser
    uv run python -m playwright install --only-shell chromium     # once
    uv run python scripts/demo_lab.py run --fresh                 # reset + full workflow
    uv run python scripts/demo_lab.py run --fresh --serve         # ... then keep serving
    uv run python scripts/demo_lab.py serve                       # serve existing demo state

``run`` resets the demo directory (database, checkpoints, keys, outputs), starts the lab
fixture on 127.0.0.1:8765, and drives the whole approved workflow through the real HTTP
API with real headless Chromium (``--fake-browser`` uses the in-process test driver
instead). The DOCX report is reopened with python-docx and validated against the stored
records. ``serve`` exposes the API on 127.0.0.1:8000 for the dashboard (``npm run dev``).

Demo-only configuration (workers enabled, capabilities enabled by the demo admin) is set
here in code; shipped configurations keep workers disabled and capabilities off.
Everything runs on loopback; the target is a simulated application.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import threading
import time
from pathlib import Path

import uvicorn

from secassess.api.app import create_app
from secassess.api.platform import Platform, build_platform
from secassess.labs.demo_fixture import create_demo_app
from secassess.labs.demo_workflow import PASSWORD, PORT, run_demo
from secassess.policy.service import PolicyConfig
from secassess.reporting.docx_report import docx_text, validate_docx

KEY_VARS = ("SECASSESS_POLICY_KEY", "SECASSESS_APPROVAL_KEY", "SECASSESS_AUDIT_KEY",
            "SECASSESS_AUTH_KEY", "SECASSESS_MASTER_KEY")
DEFAULT_DIR = Path(__file__).resolve().parents[1] / "demo_lab_data"


def _keys(d: Path) -> None:
    path = d / "demo.keys"
    if path.exists():
        keys = dict(line.split("=", 1) for line in path.read_text().split())
    else:
        keys = {k: secrets.token_hex(32) for k in KEY_VARS}
        path.write_text("".join(f"{k}={v}\n" for k, v in keys.items()))
    os.environ.update(keys)


def _start(app: object, port: int) -> uvicorn.Server:
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port,  # type: ignore[arg-type]
                                           log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline:
            raise SystemExit(f"port {port} did not start (already in use?)")
        time.sleep(0.05)
    return server


def _platform(d: Path, fake_browser: bool, fixture_app: object) -> Platform:
    _keys(d)
    if fake_browser:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from tests.phase3_support import FakeDriver

        factory = lambda: FakeDriver(fixture_app)  # noqa: E731
    else:
        from secassess.workers.playwright_driver import PlaywrightDriver

        factory = lambda: PlaywrightDriver(headless=True)  # noqa: E731
    return build_platform(database_url=f"sqlite:///{(d / 'demo.db').as_posix()}",
                          config=PolicyConfig(workers_enabled=True),
                          browser_driver_factory=factory,
                          checkpoint_path=str(d / "checkpoints.db"))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=["run", "serve"])
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    ap.add_argument("--fresh", action="store_true", help="delete previous demo state first")
    ap.add_argument("--serve", action="store_true", help="after run, serve API on :8000")
    ap.add_argument("--host", default="127.0.0.1",
                    help="API bind address for --serve (0.0.0.0 inside the demo container)")
    ap.add_argument("--fake-browser", action="store_true",
                    help="use the in-process test driver instead of Chromium")
    args = ap.parse_args()
    d: Path = args.dir.resolve()
    if args.fresh and d.exists():
        if not (d / "demo.keys").exists() and any(d.iterdir()):
            raise SystemExit(f"refusing to delete {d}: it does not look like a demo directory")
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)

    fixture_app, state = create_demo_app()
    _start(fixture_app, PORT)
    print(f"lab fixture (simulated target): http://127.0.0.1:{PORT}/")
    plat = _platform(d, args.fake_browser, fixture_app)

    if args.command == "run":
        t0 = time.monotonic()
        out = run_demo(platform=plat, fixture_state=state, workdir=d / "out")
        rep = out["report"]
        data = Path(rep["path"]).read_bytes()
        # Reopen from disk and validate against the stored model and current records.
        model = plat.reports.model(out["project_id"], rep["id"])
        problems = validate_docx(data, model, forbidden=(PASSWORD,))
        lines = docx_text(data)
        print(json.dumps({k: out[k] for k in ("recon_import", "browser", "orchestrator",
                                              "wave", "review_decisions",
                                              "coverage_updates")}, indent=2))
        print(f"report: {rep['path']}")
        print(f"  sha256 {rep['sha256']} (byte integrity only)")
        print(f"  {len(lines)} text blocks; findings={rep['findings']} "
              f"unconfirmed={rep['unconfirmed']}")
        print(f"  reopened + validated against stored records: "
              f"{'OK' if not problems else problems}")
        print(f"  API validation: {rep['validation']['valid']} {rep['validation']['problems']}")
        print(f"elapsed: {time.monotonic() - t0:.1f}s; summary: {d / 'out' / 'demo_summary.json'}")
        if problems or not rep["validation"]["valid"]:
            raise SystemExit(1)

    if args.command == "serve" or args.serve:
        print("API on http://127.0.0.1:8000 -- run `npm --prefix frontend run dev` and open "
              "http://127.0.0.1:5173. Demo sign-ins: ana|aaron|rita|admin@demo.test / "
              f"{PASSWORD}. Ctrl+C to stop.")
        uvicorn.run(create_app(platform=plat), host=args.host, port=8000,
                    log_level="warning")


if __name__ == "__main__":
    main()
