"""Build an agent prompt from assigned knowledge — as fenced, cited, untrusted data.

The system part is always a ReviewedPrompt. Retrieved chunks and recalled memory are added
with ``PromptEnvelope.add_untrusted`` (redacted, fenced with a per-envelope nonce). Chunks
with instruction-like text are labelled so reviewers can see them; they still carry no
authority. Agents read only collections assigned to them (``Reader.agent``).
"""

from __future__ import annotations

from collections.abc import Sequence

from secassess.security.prompt_boundary import PromptEnvelope, ReviewedPrompt

from .hub import KnowledgeHub, Reader
from .memory import Recalled


def build_agent_context(
    *, hub: KnowledgeHub, agent: Reader, system: ReviewedPrompt, query: str,
    top_k: int = 5, memory: Sequence[Recalled] = (),
) -> tuple[PromptEnvelope, list[str]]:
    if agent.kind != "agent":
        raise ValueError("agent context requires an agent reader")
    env = PromptEnvelope(system)
    cites: list[str] = []
    for hit in hub.search(agent, query, top_k=top_k).hits:
        c = hit.citation
        flag = f" suspicious={','.join(hit.suspicious_instructions)}" if (
            hit.suspicious_instructions) else ""
        label = f"knowledge {c.document_title} [{c.locator}] chunk={c.chunk_id}{flag}"
        env.add_untrusted(label, hit.text)
        cites.append(c.chunk_id)
    for r in memory:
        tag = " requires_current_evidence" if r.requires_current_evidence else ""
        env.add_untrusted(f"memory {r.item.id} v{r.item.version}{tag}", r.content)
    return env, cites
