"""Model-assisted specialist reviewer (Phase 11.1).

Wraps an existing rule-based specialist. For every review it:

1. runs the rules first (the baseline, always produced);
2. if an administrator assigned a usable model to this agent, builds a prompt from the
   approved system prompts, the reviewed ``evidence-review`` SKILL.md and the cited
   knowledge references, with the review packet as fenced, redacted untrusted data;
3. asks the model for a ``ModelReviewOutput`` through ``StructuredModelClient``;
4. keeps only model candidates whose references exist in the packet (observation, its
   evidence id, feature, and an expected objective for that feature) and converts them into
   the same ``RawCandidate`` contract the rules use, with one machine-checkable assertion;
5. returns rules + model candidates. The wave runner then validates the result and the
   independent verifier re-reads the stored observation for every assertion, so a claim the
   evidence does not support is rejected regardless of who made it.

A model can only add *candidates*: it cannot run tools, approve, confirm a finding, change
scope or budgets. If the model is unavailable, blocked, over budget, fails or returns invalid
output, the rule-based result is returned with a note saying so.
"""

from __future__ import annotations

import json
from typing import Any

from secassess.contracts.assessment import Assertion, ImpactAssessment, SpecialistDomain
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.orchestrator.prompt_builder import PromptBuilder, PromptBuildError
from secassess.review.specialists import RawCandidate, RawResult, ReviewPacket, SpecialistAgent

from .assignments import AgentModelService
from .client import StructuredModelClient
from .schemas import ModelCandidate, ModelReviewOutput, schema_hint

MAX_OBSERVATIONS = 80
MAX_PACKET_CHARS = 8_000  # keeps prompts small enough for local models

# Observation kinds each domain reviews first when the packet must be trimmed. This only
# orders what is *sent*; it never changes what the rules or the verifier see.
DOMAIN_KINDS: dict[SpecialistDomain, tuple[str, ...]] = {
    SpecialistDomain.AUTHENTICATION: ("form", "cookie_attributes", "http_response", "endpoint"),
    SpecialistDomain.SESSION: ("cookie_attributes", "http_response", "form"),
    SpecialistDomain.AUTHORIZATION: ("endpoint", "http_response"),
    SpecialistDomain.API: ("endpoint", "http_response", "security_header", "js_reference"),
    SpecialistDomain.CLIENT_INPUT: ("form", "js_reference", "security_header"),
    SpecialistDomain.SERVER_INPUT: ("form", "endpoint"),
    SpecialistDomain.FILE_HANDLING: ("form", "endpoint"),
    SpecialistDomain.CONFIGURATION: ("security_header", "cookie_attributes", "technology",
                                     "http_response", "rate_limit"),
    SpecialistDomain.PRIVACY: ("http_response", "cookie_attributes", "endpoint"),
    SpecialistDomain.BUSINESS_LOGIC: ("endpoint", "form"),
    SpecialistDomain.AI_APPLICATION: ("endpoint", "js_reference"),
}


def node_id(domain: SpecialistDomain) -> str:
    return f"specialist.{domain.value}"


class ModelAssistedSpecialist:
    def __init__(self, rules: SpecialistAgent, *, assignments: AgentModelService,
                 client: StructuredModelClient, prompts: PromptBuilder) -> None:
        self._rules = rules
        self._assignments = assignments
        self._client = client
        self._prompts = prompts

    @property
    def domain(self) -> SpecialistDomain:
        return self._rules.domain

    @property
    def agent_id(self) -> str:
        return self._rules.agent_id

    # ----------------------------------------------------------------- review
    def review(self, packet: ReviewPacket) -> dict[str, Any]:
        baseline = RawResult.model_validate(self._rules.review(packet))
        res = self._assignments.resolve(packet.project_id, node_id(self.domain))
        if res.state.value == "rule_based":
            return baseline.model_dump(mode="json")
        if not res.usable:
            return self._with_note(baseline, f"Model not used: {res.reason} Rules only.")
        try:
            envelope, _manifest = self._prompts.build(
                role="evidence_reviewer", task_kind=None, agent=None,
                state={"domain": self.domain.value}, skills=("evidence-review",),
                extra_system=self._instructions())
        except PromptBuildError as exc:
            return self._with_note(baseline, f"Model not used: {exc}. Rules only.")
        packet_json, sent = self._packet(packet)
        envelope.add_untrusted("review packet", packet_json)
        envelope.closing = ("Now reply with ONE JSON object in the shape given in your "
                            "instructions, and nothing else.")
        actor = Principal(id=self.agent_id, kind=PrincipalKind.AGENT,
                          roles=frozenset({Role.ANALYST}))
        out = self._client.generate(
            resolution=res, schema=ModelReviewOutput, envelope=envelope,
            project_id=packet.project_id, engagement_id=packet.engagement_id, actor=actor,
            correlation_id=packet.wave_id, should_stop=packet.should_stop)
        if not out.ok or out.output is None:
            return self._with_note(
                baseline, f"Model {out.status.value}: {out.reason}. Rules only.")
        accepted, dropped = self._convert(packet, out.output, model=f"{out.provider}/{out.model}")
        model_missing = tuple(f"model: {m}" for m in out.output.missing_information[:10])
        note = (f"Model-assisted ({out.provider}/{out.model}): {len(accepted)} candidate(s) "
                f"proposed, {dropped} dropped for unknown references; "
                f"{sent} of {len(packet.observations)} observations sent; "
                f"summary: {out.output.observation_summary[:600]}")
        result = RawResult(
            candidates=(baseline.candidates + tuple(accepted))[:50],
            missing_evidence=(baseline.missing_evidence + model_missing)[:50],
            notes=note[:2000])
        return result.model_dump(mode="json")

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _with_note(r: RawResult, note: str) -> dict[str, Any]:
        merged = f"{r.notes} | {note}" if r.notes else note
        return r.model_copy(update={"notes": merged[:2000]}).model_dump(mode="json")

    def _instructions(self) -> str:
        return (
            f"## Task: {self.domain.value} evidence review (structured output)\n"
            "Review only the fenced review packet. Propose a candidate only when one stored "
            "observation directly shows it, and name that observation's id, one of its evidence "
            "ids, the exact attribute and its exact stored value. Use only feature ids and "
            "test case ids that appear in the packet. If the evidence is insufficient, propose "
            "nothing and list what is missing. You cannot confirm findings, approve actions, "
            "run tools or change scope; your output is a proposal checked by an independent "
            "verifier and a human reviewer.\n"
            "Be concise: at most 3 candidates, at most 5 evidence_refs, a summary under 60 "
            "words, short list items.\n"
            "Reply with ONE JSON object and nothing else, in this shape:\n"
            f"{schema_hint(ModelReviewOutput)}"
        )

    @staticmethod
    def _packet_json(p: ReviewPacket) -> str:
        return ModelAssistedSpecialist._packet(p)[0]

    @staticmethod
    def _packet(p: ReviewPacket) -> tuple[str, int]:
        """(packet JSON, observations sent). Domain-relevant kinds go first so trimming to
        the size limit drops the least relevant evidence."""
        order = {k: i for i, k in enumerate(DOMAIN_KINDS.get(p.domain, ()))}
        ranked = sorted(p.observations, key=lambda o: (order.get(o["kind"], len(order)),
                                                       str(o["id"])))
        # Only the fields a reviewer needs; ids stay intact for verification.
        observations = [{k: o[k] for k in ("id", "kind", "subject", "attributes",
                                           "evidence_refs") if k in o}
                        for o in ranked[:MAX_OBSERVATIONS]]
        data = {
            "domain": p.domain.value,
            "features": p.features,
            "expected": p.expected,
            "observations": observations,
            "knowledge_references": p.knowledge,
        }
        text = json.dumps(data, sort_keys=True, default=str)
        while len(text) > MAX_PACKET_CHARS and data["observations"]:
            data["observations"] = data["observations"][: len(data["observations"]) * 3 // 4]
            text = json.dumps(data, sort_keys=True, default=str)
        return text, len(data["observations"])

    def _convert(self, p: ReviewPacket, out: ModelReviewOutput, *,
                 model: str) -> tuple[list[RawCandidate], int]:
        obs = {o["id"]: o for o in p.observations}
        features = {f["id"] for f in p.features}
        expected = {(e["test_case_id"], fid) for e in p.expected for fid in e["feature_ids"]}
        accepted: list[RawCandidate] = []
        dropped = 0
        for c in out.candidates:
            if not self._references_ok(c, obs, features, expected):
                dropped += 1
                continue
            try:
                accepted.append(RawCandidate(
                    title=c.title, claim=c.claim,
                    # The claimed value is part of the key: contradicting claims must never
                    # be merged into one candidate by de-duplication.
                    claim_key=(f"llm:{self.domain.value}:{c.observation_id}:{c.attribute}="
                               f"{json.dumps(c.equals)}")[:200],
                    feature_ids=(c.feature_id,), test_case_ids=(c.test_case_id,),
                    evidence_ids=(c.evidence_id,),
                    assertions=(Assertion(observation_id=c.observation_id, attribute=c.attribute,
                                          equals=c.equals),),
                    severity_proposed=c.severity, severity_justification=c.severity_justification,
                    confidence=c.confidence, uncertainty=c.uncertainty,
                    impact=p.impact.get(c.feature_id, ImpactAssessment()),
                    limitations=(f"Model-assisted proposal ({model}); not independently "
                                 "confirmed. Passive evidence review; no live validation.",),
                ))
            except ValueError:
                dropped += 1
        return accepted, dropped

    @staticmethod
    def _references_ok(c: ModelCandidate, obs: dict[str, dict[str, Any]], features: set[str],
                       expected: set[tuple[str, str]]) -> bool:
        o = obs.get(c.observation_id)
        return bool(o and c.evidence_id in o.get("evidence_refs", [])
                    and c.feature_id in features and (c.test_case_id, c.feature_id) in expected)


def wrap_agents(agents: tuple[SpecialistAgent, ...], *, assignments: AgentModelService,
                client: StructuredModelClient, prompts: PromptBuilder,
                ) -> tuple[SpecialistAgent, ...]:
    return tuple(ModelAssistedSpecialist(a, assignments=assignments, client=client,
                                         prompts=prompts) for a in agents)
