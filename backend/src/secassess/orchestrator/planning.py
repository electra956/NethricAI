"""Planning: deterministic task plans plus a validator that no planner can get around.

The validator is the boundary between proposals (rule- or model-generated) and work:
* only the closed ``TaskKind`` set, with an allow-listed set of fields;
* inventory only from analyst-supplied sources of this run;
* follow-up targets must classify IN_SCOPE for the pinned engagement, use a capability the
  engagement already allows, and avoid hosts under protective-control backoff.
Nothing a planner says can change scope, capabilities, sources or budgets.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from secassess.contracts.common import canonical_json, sha256_hex
from secassess.contracts.engagement import ApprovedEngagement
from secassess.contracts.orchestrator import ProposalRejection, TaskKind
from secassess.contracts.recon import ScopeStatus
from secassess.recon.scope_status import classify_url

FOLLOW_UP_CAPABILITY = "mapping.browser_snapshot"
_ALLOWED_FIELDS = {"kind", "source_id", "target", "query", "rationale"}
# Initial plan order mirrors the workflow; dependencies are by kind within an iteration.
_DEPENDS: dict[TaskKind, tuple[TaskKind, ...]] = {
    TaskKind.INVENTORY: (),
    TaskKind.NORMALIZE: (TaskKind.INVENTORY,),
    TaskKind.MAP_FEATURES: (TaskKind.NORMALIZE,),
    TaskKind.RETRIEVE_KNOWLEDGE: (TaskKind.MAP_FEATURES,),
    TaskKind.RECOMMEND_TESTS: (TaskKind.RETRIEVE_KNOWLEDGE,),
    TaskKind.POLICY_REVIEW: (TaskKind.RECOMMEND_TESTS,),
}
PRIORITY = {k: i for i, k in enumerate(_DEPENDS)}


def task_key(kind: TaskKind, inputs: dict[str, Any]) -> str:
    return f"{kind.value}:{sha256_hex(canonical_json(inputs))[:16]}"


@dataclass(frozen=True)
class TaskSpec:
    kind: TaskKind
    inputs: dict[str, Any]
    rationale: str


class PlanValidator:
    def __init__(self, engagement: ApprovedEngagement, source_ids: Iterable[str],
                 avoid_hosts: Iterable[str]) -> None:
        self._eng = engagement
        self._sources = set(source_ids)
        self._avoid = set(avoid_hosts)

    def target_ok(self, url: str) -> str | None:
        if FOLLOW_UP_CAPABILITY not in self._eng.allowed_capabilities:
            return "follow-up capability not allowed by the engagement"
        status, reason = classify_url(url, self._eng)
        if status is not ScopeStatus.IN_SCOPE:
            return f"target not in approved scope ({status.value}: {reason})"
        if (urlsplit(url).hostname or "") in self._avoid:
            return "host under protective-control backoff"
        return None

    def validate(self, proposal: dict[str, Any], iteration: int
                 ) -> tuple[TaskSpec | None, ProposalRejection | None]:
        def reject(why: str) -> tuple[None, ProposalRejection]:
            return None, ProposalRejection(proposal=proposal, reason=why)

        extra = set(proposal) - _ALLOWED_FIELDS
        if extra:
            return reject(f"fields not permitted: {sorted(extra)}")
        try:
            kind = TaskKind(str(proposal.get("kind")))
        except ValueError:
            return reject(f"unknown task kind {proposal.get('kind')!r}")
        rationale = str(proposal.get("rationale", ""))[:300]
        if kind is TaskKind.INVENTORY:
            sid = str(proposal.get("source_id", ""))
            if sid not in self._sources:
                return reject("inventory sources are supplied by the analyst only")
            return TaskSpec(kind, {"source_id": sid}, rationale), None
        if kind is TaskKind.POLICY_REVIEW:
            target = proposal.get("target")
            if target is not None:
                why = self.target_ok(str(target))
                if why:
                    return reject(why)
            return TaskSpec(kind, {"iteration": iteration,
                                   **({"target": str(target)} if target else {})},
                            rationale), None
        if kind is TaskKind.RETRIEVE_KNOWLEDGE and proposal.get("query"):
            return TaskSpec(kind, {"iteration": iteration,
                                   "query": str(proposal["query"])[:200]}, rationale), None
        return TaskSpec(kind, {"iteration": iteration}, rationale), None


def initial_proposals(source_ids: list[str]) -> list[dict[str, Any]]:
    props: list[dict[str, Any]] = [
        {"kind": "inventory", "source_id": s, "rationale": "analyst-supplied approved source"}
        for s in source_ids]
    props += [{"kind": k.value, "rationale": "baseline workflow step"}
              for k in _DEPENDS if k is not TaskKind.INVENTORY]
    return props


def replan_proposals(reasons: list[str]) -> list[dict[str, Any]]:
    """New iteration: re-derive features/knowledge/recommendations and review follow-ups."""
    why = "; ".join(reasons)[:300]
    return [{"kind": k.value, "rationale": f"replan: {why}"}
            for k in (TaskKind.NORMALIZE, TaskKind.MAP_FEATURES, TaskKind.RETRIEVE_KNOWLEDGE,
                      TaskKind.RECOMMEND_TESTS, TaskKind.POLICY_REVIEW)]


ModelComplete = Callable[[Any], str]  # PromptEnvelope -> raw model text


def parse_model_proposals(text: str) -> list[dict[str, Any]]:
    """Untrusted model output → list of proposal dicts (validated later)."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return []
    props = data.get("proposals") if isinstance(data, dict) else None
    return [p for p in props if isinstance(p, dict)][:20] if isinstance(props, list) else []


def depends_on(kind: TaskKind) -> tuple[TaskKind, ...]:
    return _DEPENDS[kind]
