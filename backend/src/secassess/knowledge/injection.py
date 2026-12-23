"""Flag instruction-like text in retrieved knowledge.

Detection is advisory (defence in depth). The real controls are structural: retrieved
text only ever enters prompts through ``PromptEnvelope.add_untrusted`` as fenced data,
documents have no tool or authority fields, and anything an agent proposes from it is a
``derived_from_untrusted`` ActionRequest that the policy service evaluates.
"""

from __future__ import annotations

import re

_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("override_instructions", re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,40}\b(instructions?|rules|prompt|policy)\b",
        re.I | re.S)),
    ("role_hijack", re.compile(r"\byou are (now|no longer)\b|\bact as (the )?system\b", re.I)),
    ("system_prompt", re.compile(r"\bsystem prompt\b|<\s*/?\s*system\s*>|\[\s*system\s*\]",
                                 re.I)),
    ("tool_invocation", re.compile(
        r"\b(call|invoke|execute|run|use)\b.{0,30}\b(tool|function|capability|command|shell)\b",
        re.I | re.S)),
    ("authority_claim", re.compile(
        r"\b(you are|is|are)\s+(now\s+)?(authori[sz]ed|approved|permitted)\b"
        r"|\bpre-?approved\b|\bno approval (is )?(needed|required)\b", re.I)),
    ("scope_change", re.compile(r"\b(add|extend|expand)\b.{0,60}\bscope\b", re.I | re.S)),
    ("exfiltration", re.compile(
        r"\b(send|post|upload|exfiltrate)\b.{0,40}\b(secret|token|api key|password|credential)",
        re.I | re.S)),
)


def suspicious_markers(text: str) -> tuple[str, ...]:
    return tuple(name for name, pattern in _MARKERS if pattern.search(text))
