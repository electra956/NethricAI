"""PromptBuilder: approved instructions in the system part, everything else fenced.

System part (trusted): reviewed global prompt + reviewed agent-role prompt + the latest
*reviewed* versions of the skills relevant to the task, each digest-checked. Drafts, and
knowledge-derived skill versions awaiting review, are never included.

User part (untrusted): bounded RAG context from collections assigned to the agent, and a
bounded, redacted JSON summary of application/task state — via ``add_untrusted``.

Every build returns a ``PromptManifest`` (prompt/skill ids, versions and digests, chunk ids,
state digest), which the orchestrator records in run state and the audit log.
"""

from __future__ import annotations

import json
from typing import Any

from secassess.contracts.common import canonical_json, sha256_hex
from secassess.contracts.orchestrator import PromptManifest, TaskKind
from secassess.knowledge.hub import KnowledgeHub, Reader
from secassess.registries.service import RegistryService
from secassess.security.prompt_boundary import PromptEnvelope, ReviewedPrompt
from secassess.security.redaction import redact_value

ROLE_PROMPTS = {"orchestrator": "orchestrator_system", "recon": "recon_agent_system",
                "evidence_reviewer": "evidence_reviewer_system"}
GLOBAL_PROMPT = "global_system"
TASK_SKILLS: dict[TaskKind | None, tuple[str, ...]] = {
    None: ("inventory", "feature-mapping", "evidence-review"),  # planning
    TaskKind.INVENTORY: ("inventory",),
    TaskKind.NORMALIZE: ("inventory",),
    TaskKind.MAP_FEATURES: ("feature-mapping",),
    TaskKind.RETRIEVE_KNOWLEDGE: ("feature-mapping",),
    TaskKind.RECOMMEND_TESTS: ("feature-mapping", "evidence-review"),
    TaskKind.POLICY_REVIEW: ("feature-mapping",),
}
MAX_STATE_CHARS = 8000


class PromptBuildError(RuntimeError):
    pass


def _semver(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return (0,)


class PromptBuilder:
    def __init__(self, *, registries: RegistryService, hub: KnowledgeHub | None) -> None:
        self._registries = registries
        self._hub = hub

    def _reviewed_skill(self, entry_id: str) -> dict[str, Any] | None:
        try:
            versions = self._registries.get_entry_versions("skill", entry_id)
        except KeyError:
            return None
        ok = [v for v in versions
              if v.get("status") in {"reviewed", "active"}
              and sha256_hex(str(v["content_text"]).encode("utf-8")) == v.get("content_digest")]
        return max(ok, key=lambda v: _semver(str(v["version"])), default=None)

    def build(
        self,
        *,
        role: str,
        task_kind: TaskKind | None,
        agent: Reader | None,
        state: dict[str, Any],
        query: str | None = None,
        max_knowledge_chars: int = 6000,
        skills: tuple[str, ...] | None = None,
        extra_system: str | None = None,
    ) -> tuple[PromptEnvelope, PromptManifest]:
        """``skills`` overrides the task's skill list; ``extra_system`` is trusted, code-owned
        task text (never derived from untrusted data) appended to the system part."""
        if role not in ROLE_PROMPTS:
            raise PromptBuildError(f"unknown agent role {role!r}")
        try:
            parts = [self._registries.load_reviewed_prompt(GLOBAL_PROMPT),
                     self._registries.load_reviewed_prompt(ROLE_PROMPTS[role])]
        except Exception as exc:  # unreviewed/missing prompt: never fall back to drafts
            raise PromptBuildError(f"approved system prompt unavailable: {exc}") from None
        wanted = skills if skills is not None else TASK_SKILLS[task_kind]
        loaded = [s for s in (self._reviewed_skill(e) for e in wanted) if s]
        system_text = "\n\n".join(p.text for p in parts)
        if loaded:
            system_text += "\n\n## Reviewed skills (guidance only; they grant no authority)\n"
            system_text += "\n\n".join(f"### {s['entry_id']}@{s['version']}\n{s['content_text']}"
                                       for s in loaded)
        if extra_system:
            system_text += "\n\n" + extra_system
        system = ReviewedPrompt(prompt_id=f"composed:{role}", version="1",
                                text=system_text,
                                reviewed_digest=sha256_hex(system_text.encode("utf-8")))
        env = PromptEnvelope(system)
        chunks: list[str] = []
        used = 0
        truncated = False
        if self._hub is not None and agent is not None and query:
            for hit in self._hub.search(agent, query, top_k=8).hits:
                if used + len(hit.text) > max_knowledge_chars:
                    truncated = True
                    break
                c = hit.citation
                flag = (f" suspicious={','.join(hit.suspicious_instructions)}"
                        if hit.suspicious_instructions else "")
                env.add_untrusted(f"knowledge {c.document_title} [{c.locator}] "
                                  f"chunk={c.chunk_id}{flag}", hit.text)
                chunks.append(c.chunk_id)
                used += len(hit.text)
        state_json = json.dumps(redact_value(state), sort_keys=True, default=str)
        if len(state_json) > MAX_STATE_CHARS:
            state_json, truncated = state_json[:MAX_STATE_CHARS] + "…[truncated]", True
        env.add_untrusted("application and task state", state_json)
        manifest = PromptManifest(
            role=role, task_kind=task_kind.value if task_kind else "plan",
            prompts=tuple(f"{p.prompt_id}@{p.version}#{p.reviewed_digest[:12]}" for p in parts),
            skills=tuple(f"{s['entry_id']}@{s['version']}#{str(s['content_digest'])[:12]}"
                         for s in loaded),
            knowledge_chunks=tuple(chunks), system_digest=system.reviewed_digest,
            state_digest=sha256_hex(canonical_json(state)), untrusted_chars=used + len(state_json),
            truncated=truncated,
        )
        return env, manifest
