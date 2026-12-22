"""Versioned Prompt, Skill, Tool, and Agent registries.

Security model:
- Prompts are trusted instruction templates (`ReviewedPrompt`), pinned by SHA-256.
- Skills are reviewed reference procedures that reference catalogued capability IDs.
- Tools mirror the deterministic governance `CapabilityRegistry` (read-only);
  registry edits can NEVER enable capabilities or bypass `PolicyConfig`.
- Agents declare prompt/skill links and proposed capability references only.
- Creating, updating, or reviewing Prompt/Skill/Agent versions requires a human
  ADMIN or REVIEWER; unauthorized attempts are denied and audited.
"""

from secassess.registries.service import (
    REGISTRY_KINDS,
    RegistryAccessError,
    RegistryService,
    parse_skill_markdown,
)

__all__ = [
    "REGISTRY_KINDS",
    "RegistryAccessError",
    "RegistryService",
    "parse_skill_markdown",
]
