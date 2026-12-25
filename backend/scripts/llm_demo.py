"""Phase 11.1 demonstration: rule-based vs model-assisted review vs independent verification.

    uv run python scripts/llm_demo.py                                  # deterministic mock
    uv run python scripts/llm_demo.py --provider ollama --model qwen3.5:2b
    uv run python scripts/llm_demo.py --provider ollama --model mistral:latest --timeout 240

1. Runs the full isolated-lab demo workflow (simulated target on 127.0.0.1:8765, in-process
   browser driver). Its review wave is rule-based: this is the baseline.
2. Configures the chosen model in the demo project, runs a connection test and assigns the
   model to one specialist (configuration by default) (an administrator action).
3. Runs one more review wave for that domain. The specialist runs its rules, asks the
   model for structured analysis, keeps model claims whose references exist, and submits
   them through the same contract; the independent verifier re-reads the stored
   observation for every claim.
4. Prints the three views side by side and writes them to ``<dir>/out/llm_demo.json``.

Only local providers are offered (``mock``, ``ollama``, ``openai_compatible`` on loopback),
so no evidence leaves the machine. The ``mock`` model is a deterministic test model that
emits one supported and one deliberately contradicting claim; it is not analysis.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import demo_lab

from secassess.contracts.assessment import SpecialistDomain
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.intelligence.assignments import AssignmentMode
from secassess.labs.demo_fixture import create_demo_app
from secassess.labs.demo_workflow import PORT, run_demo
from secassess.review.waves import WaveBudget


def _views(plat: Any, pid: str, eid: str, domain: SpecialistDomain) -> dict[str, dict[str, Any]]:
    out = {}
    for v in plat.findings.list_candidates(pid, eid):
        if v.candidate.domain is not domain:
            continue
        failed = [f"{c.name}: {c.detail}" for c in v.verification.checks if not c.ok] \
            if v.verification else []
        a = v.candidate.assertions[0]
        out[v.candidate.id] = {
            "title": v.candidate.title, "state": v.state.value,
            "produced_by": v.candidate.produced_by,
            "model_assisted": "Model-assisted" in v.candidate.limitations[0],
            "assertion": f"{a.observation_id[:16]}… {a.attribute} == {a.equals!r}",
            "failed_checks": failed,
        }
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--provider", default="mock", choices=["mock", "ollama", "openai_compatible"])
    ap.add_argument("--model", default="mock-evidence-v1")
    ap.add_argument("--base-url", default=None, help="loopback URL for ollama/openai_compatible")
    ap.add_argument("--timeout", type=float, default=115.0, help="model timeout seconds (≤115)")
    ap.add_argument("--max-output-tokens", type=int, default=1536)
    ap.add_argument("--dir", type=Path, default=None, help="work directory (default: temp)")
    ap.add_argument("--domain", default="configuration",
                    choices=[x.value for x in SpecialistDomain],
                    help="specialist to assign the model to (the lab has configuration "
                         "weaknesses; session has none)")
    args = ap.parse_args()
    domain = SpecialistDomain(args.domain)
    agent = f"specialist.{domain.value}"

    d = (args.dir or Path(tempfile.mkdtemp(prefix="nethric-llm-demo-"))).resolve()
    if d.exists() and (d / "demo.keys").exists():
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)
    fixture_app, state = create_demo_app()
    demo_lab._start(fixture_app, PORT)
    plat = demo_lab._platform(d, True, fixture_app)

    print("1/3 running the isolated-lab demo workflow (rule-based review)…", flush=True)
    base = run_demo(platform=plat, fixture_state=state, workdir=d / "out")
    pid, eid = base["project_id"], base["engagement_id"]
    rules = _views(plat, pid, eid, domain)

    print(f"2/3 configuring {args.provider} / {args.model} for {agent}…", flush=True)
    admin_user = next(u for u in plat.users.list_all() if u.email == "admin@demo.test")
    admin = Principal(id=admin_user.id, kind=PrincipalKind.HUMAN,
                      roles=frozenset({Role.ADMIN, Role.ANALYST}))
    row = plat.models.create(
        project_id=pid, provider=args.provider, model_name=args.model,
        display_name=f"{args.provider}:{args.model}", base_url=args.base_url, api_version=None,
        secret_ref_id=None, is_default=False, enabled=True,
        settings={"max_output_tokens": args.max_output_tokens,
                  "timeout_seconds": min(args.timeout, 115.0)},
        created_by=admin.id)
    test = plat.model_gateway.test_config(config=row, actor=admin,
                                          external_processing_allowed=False)
    plat.models.record_test_result(pid, row.id, status="ok" if test.ok else "failed",
                                   latency_ms=test.latency_ms, error=test.error,
                                   preview=test.preview)
    res = plat.agent_models.assign(project_id=pid, agent_id=agent, mode=AssignmentMode.EXPLICIT,
                                   config_id=row.id, updated_by=admin.id)
    print(f"    connection test: {'ok' if test.ok else test.error_kind}; state: {res.state.value}")

    print(f"3/3 running a {domain.value} review wave with the model assigned…", flush=True)
    ana_user = next(u for u in plat.users.list_all() if u.email == "ana@demo.test")
    ana = Principal(id=ana_user.id, kind=PrincipalKind.HUMAN, roles=frozenset({Role.ANALYST}))
    t0 = time.monotonic()
    wave = plat.review_waves.run(engagement_id=eid, analyst=ana,
                                 domains=[domain],
                                 budget=WaveBudget(task_timeout_s=120, max_seconds=300))
    task = next(t for t in wave["tasks"] if t["domain"] == domain.value)
    after = _views(plat, pid, eid, domain)
    new = {k: v for k, v in after.items() if k not in rules}
    calls = plat.llm_calls.list(project_id=pid, engagement_id=eid)
    report = {
        "model": f"{args.provider}/{args.model}",
        "agent": agent,
        "simulated_target": f"http://127.0.0.1:{PORT}/ (isolated lab fixture)",
        "rule_based": list(rules.values()),
        "model_assisted": {
            "wave_task_status": task["status"],
            "wave_task_reason": task["reason"],
            "submitted": len(task["candidates"]),
            "merged_into_existing": len(task["merged"]),
            "seconds": round(time.monotonic() - t0, 1),
            "llm_call": calls[0] if calls else None,
            "new_candidates": list(new.values()),
            "model_missing_information": [m for m in task["missing_evidence"]
                                          if m.startswith("model:")],
        },
        "independent_verification": {
            "verified": [v["title"] for v in new.values() if v["state"] == "verified"],
            "rejected": [{"title": v["title"], "why": v["failed_checks"]}
                         for v in new.values() if v["state"] == "rejected"],
            "confirmed_by_model": 0,
            "note": "Candidates stay unconfirmed until independent audit and human review.",
        },
    }
    (d / "out" / "llm_demo.json").write_text(json.dumps(report, indent=2, default=str))
    print(json.dumps(report, indent=2, default=str))
    print(f"\nwritten: {d / 'out' / 'llm_demo.json'}")


if __name__ == "__main__":
    main()
