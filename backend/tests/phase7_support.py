"""Phase 7 test support: a lab engagement with evidence that specialist reviewers can use."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secassess.contracts.recon import ObservationOrigin, ReconModule
from secassess.recon.parsers import ImportFormat

from .phase6_support import API, BASE, PAGES, E, OrchRig, build

CAPTURE = {"records": [
    {"type": "http", "url": f"{BASE}/login", "status": 200, "title": "Sign in",
     "headers": {"Content-Type": "text/html", "Set-Cookie": "sid=abc123; Path=/"}},
    {"type": "http", "url": f"{BASE}/api/v1/items", "status": 200,
     "headers": {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*",
                 "Access-Control-Allow-Credentials": "true"}},
]}


def build_review_rig(tmp_path: Path, *, evidence: bool = True,
                     engagement_kw: dict[str, Any] | None = None, **kw: Any) -> OrchRig:
    rig = build(tmp_path, engagement_kw={"allowed_capabilities": frozenset(
        {"inventory.import", "mapping.browser_snapshot", "evidence.review"}),
        **(engagement_kw or {})}, **kw)
    rig.plat.core.capabilities.enable("evidence.review", rig.admin)
    rig.plat.review_waves.install(rig.admin)
    if evidence:
        for records in (PAGES, API, CAPTURE):
            r = rig.plat.recon.run_import(
                engagement_id=E, requested_by=rig.analyst, origin=ObservationOrigin.LAB_FIXTURE,
                source_label="lab_capture", fmt=ImportFormat.RECORDS_JSON,
                modules=list(ReconModule), content=json.dumps(records).encode())
            assert r.status.value == "completed", r
    return rig
