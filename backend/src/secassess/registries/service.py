"""Registry loading, versioning, review workflow, and RBAC enforcement."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role, sha256_hex, utcnow
from secassess.policy.registries import CapabilityRegistry
from secassess.security.prompt_boundary import ReviewedPrompt
from secassess.storage.orm import RegistryEntryRow
from secassess.storage.repositories import RegistryRepository

REGISTRY_KINDS = frozenset({"prompt", "skill", "tool", "agent"})
MUTABLE_KINDS = frozenset({"prompt", "skill", "agent"})


class RegistryAccessError(PermissionError):
    """Raised when a caller attempts an unauthorized or prohibited registry operation."""


def _utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    norm = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return norm.isoformat()


def _repo_root() -> Path:
    """Directory holding the shipped ``prompts/`` and ``skills/``.

    ``SECASSESS_ROOT_DIR`` wins (container images install the package non-editable, so
    the source layout is not available). Otherwise: backend/src/secassess/registries/
    service.py -> the repository root is 4 parents up.
    """
    env = os.environ.get("SECASSESS_ROOT_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[4]


def parse_skill_markdown(text: str) -> tuple[dict[str, Any], str]:
    """Parse YAML frontmatter + Markdown body from a SKILL.md file."""
    if text.startswith("---\n") or text.startswith("---\r\n"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            raw_meta = yaml.safe_load(parts[1]) or {}
            if not isinstance(raw_meta, dict):
                raise ValueError("SKILL.md frontmatter must be a mapping")
            return raw_meta, parts[2].lstrip("\r\n")
    return {}, text


def entry_to_dict(row: RegistryEntryRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "kind": row.kind,
        "entry_id": row.entry_id,
        "version": row.version,
        "name": row.name,
        "description": row.description,
        "content_text": row.content_text,
        "metadata": row.metadata_json,
        "content_digest": row.content_digest,
        "digest_note": "SHA-256 verifies byte integrity only, not safety or correctness.",
        "trust_level": row.trust_level,
        "status": row.status,
        "reviewed_by": row.reviewed_by,
        "reviewed_at": _utc(row.reviewed_at),
        "created_by": row.created_by,
        "created_at": _utc(row.created_at),
    }


class RegistryService:
    def __init__(
        self,
        *,
        repo: RegistryRepository,
        capabilities: CapabilityRegistry,
        audit: AuditSink,
        root_dir: Path | None = None,
    ) -> None:
        self._repo = repo
        self._capabilities = capabilities
        self._audit = audit
        self._root_dir = root_dir or _repo_root()

    # ----------------------------------------------------------------- seeding
    def seed_defaults(self) -> None:
        """Idempotently load initial shipped prompts, SKILL.md files, and agent definitions."""
        prompts_dir = self._root_dir / "prompts"
        prompt_defs = [
            (
                "global_system",
                "1.0.0",
                "Global System Prompt",
                "Permanent trust, authority, scope, secret-handling, and honesty contract.",
                prompts_dir / "global_system.md",
            ),
            (
                "recon_agent_system",
                "1.0.0",
                "Recon Agent System Prompt",
                "Authorized inventory and analyst-directed mapping system instructions.",
                prompts_dir / "recon_agent_system.md",
            ),
            (
                "orchestrator_system",
                "1.0.0",
                "Orchestrator System Prompt",
                "Phase 6 supervisor: proposes typed tasks; never authorizes.",
                prompts_dir / "orchestrator_system.md",
            ),
            (
                "evidence_reviewer_system",
                "1.0.0",
                "Evidence Reviewer System Prompt",
                "Phase 11.1 model-assisted specialist review: structured proposals only.",
                prompts_dir / "evidence_reviewer_system.md",
            ),
        ]
        for entry_id, version, name, desc, path in prompt_defs:
            if not path.is_file():
                continue
            if self._repo.get_version("prompt", entry_id, version) is not None:
                continue
            content = path.read_text(encoding="utf-8")
            digest = sha256_hex(content.encode("utf-8"))
            self._repo.create(
                kind="prompt",
                entry_id=entry_id,
                version=version,
                name=name,
                description=desc,
                content_text=content,
                metadata={"source_file": f"prompts/{path.name}", "role": "system"},
                content_digest=digest,
                trust_level="trusted_instruction",
                status="reviewed",
                created_by="system.seed",
                reviewed_by="system.seed",
                reviewed_at=utcnow(),
            )

        skills_dir = self._root_dir / "skills"
        for slug in ("inventory", "feature-mapping", "evidence-review"):
            skill_path = skills_dir / slug / "SKILL.md"
            if not skill_path.is_file():
                continue
            raw = skill_path.read_text(encoding="utf-8")
            meta, _body = parse_skill_markdown(raw)
            entry_id = str(meta.get("id") or slug)
            version = str(meta.get("version") or "1.0.0")
            if self._repo.get_version("skill", entry_id, version) is not None:
                continue
            caps = list(meta.get("capabilities") or [])
            # Validate referenced capabilities exist in catalog (read-only reference).
            unknown = [c for c in caps if self._capabilities.get(str(c)) is None]
            if unknown:
                raise ValueError(f"Skill {entry_id} references unknown capabilities: {unknown}")
            self._repo.create(
                kind="skill",
                entry_id=entry_id,
                version=version,
                name=str(meta.get("name") or slug),
                description=str(meta.get("description") or ""),
                content_text=raw,
                metadata={
                    "source_file": f"skills/{slug}/SKILL.md",
                    "referenced_capabilities": caps,
                    "grants_authority": False,
                },
                content_digest=sha256_hex(raw.encode("utf-8")),
                trust_level="reference",
                status="reviewed",
                created_by="system.seed",
                reviewed_by="system.seed",
                reviewed_at=utcnow(),
            )

        agent_defs = [
            (
                "recon_agent",
                "1.0.0",
                "Recon Agent",
                "Plans approved asset inventory and analyst-directed mapping proposals only.",
                (
                    "Recon Agent references global_system@1.0.0 and recon_agent_system@1.0.0.\n"
                    "It can only propose ActionRequests for policy evaluation; it cannot execute "
                    "tools, approve requests, or widen engagement scope."
                ),
                {
                    "system_prompts": ["global_system@1.0.0", "recon_agent_system@1.0.0"],
                    "skills": ["inventory@1.0.0", "feature-mapping@1.0.0"],
                    "proposable_capabilities": [
                        "inventory.import",
                        "mapping.http_fetch",
                        "mapping.browser_snapshot",
                    ],
                    "can_approve": False,
                    "can_execute_directly": False,
                    "authority_source": "policy_service_only",
                },
            ),
            (
                "evidence_reviewer_agent",
                "1.0.0",
                "Evidence Review Assistant",
                "Offline provenance and redaction reviewer supporting human reviewers.",
                (
                    "Evidence Review Assistant references global_system@1.0.0 and "
                    "evidence-review@1.0.0.\nIt cannot confirm findings; only an independent "
                    "human reviewer may confirm a finding."
                ),
                {
                    "system_prompts": ["global_system@1.0.0"],
                    "skills": ["evidence-review@1.0.0"],
                    "proposable_capabilities": ["evidence.review"],
                    "can_approve": False,
                    "can_execute_directly": False,
                    "authority_source": "policy_service_only",
                },
            ),
            (
                "evidence_reviewer_agent",
                "1.1.0",
                "Evidence Review Assistant",
                "Specialist evidence review; optionally model-assisted (Phase 11.1).",
                (
                    "Evidence Review Assistant references global_system@1.0.0, "
                    "evidence_reviewer_system@1.0.0 and evidence-review@1.0.0.\n"
                    "When an administrator assigns a model, it proposes structured candidates "
                    "that the independent verifier checks. It cannot confirm findings; only an "
                    "independent human reviewer may confirm a finding."
                ),
                {
                    "system_prompts": ["global_system@1.0.0", "evidence_reviewer_system@1.0.0"],
                    "skills": ["evidence-review@1.0.0"],
                    "proposable_capabilities": ["evidence.review"],
                    "can_approve": False,
                    "can_execute_directly": False,
                    "authority_source": "policy_service_only",
                    "model_assisted": "optional, per-agent assignment by an administrator",
                },
            ),
            (
                "orchestrator_agent",
                "1.0.0",
                "Orchestrator",
                "Phase 6 LangGraph supervisor that plans, delegates and replans within scope.",
                (
                    "Orchestrator references global_system@1.0.0 and orchestrator_system@1.0.0.\n"
                    "It delegates analyst-supplied inventory to the Recon Agent and proposes "
                    "follow-ups for policy evaluation; it cannot approve, widen scope or "
                    "add tools."
                ),
                {
                    "system_prompts": ["global_system@1.0.0", "orchestrator_system@1.0.0"],
                    "skills": ["inventory@1.0.0", "feature-mapping@1.0.0",
                               "evidence-review@1.0.0"],
                    "proposable_capabilities": ["inventory.import", "mapping.browser_snapshot"],
                    "can_approve": False,
                    "can_execute_directly": False,
                    "authority_source": "policy_service_only",
                },
            ),
        ]
        for entry_id, version, name, desc, content, meta in agent_defs:
            if self._repo.get_version("agent", entry_id, version) is not None:
                continue
            self._repo.create(
                kind="agent",
                entry_id=entry_id,
                version=version,
                name=name,
                description=desc,
                content_text=content,
                metadata=meta,
                content_digest=sha256_hex(content.encode("utf-8")),
                trust_level="reference",
                status="reviewed",
                created_by="system.seed",
                reviewed_by="system.seed",
                reviewed_at=utcnow(),
            )

    # ----------------------------------------------------------------- queries
    def list_entries(self, kind: str) -> list[dict[str, Any]]:
        if kind not in REGISTRY_KINDS:
            raise ValueError(f"Unknown registry kind: {kind}")
        if kind == "tool":
            return self._tool_entries()
        return [entry_to_dict(r) for r in self._repo.list_by_kind(kind)]

    def get_entry_versions(self, kind: str, entry_id: str) -> list[dict[str, Any]]:
        if kind not in REGISTRY_KINDS:
            raise ValueError(f"Unknown registry kind: {kind}")
        if kind == "tool":
            return [e for e in self._tool_entries() if e["entry_id"] == entry_id]
        return [entry_to_dict(r) for r in self._repo.get_versions(kind, entry_id)]

    def load_reviewed_prompt(self, entry_id: str, version: str = "1.0.0") -> ReviewedPrompt:
        row = self._repo.get_version("prompt", entry_id, version)
        if row is None:
            raise KeyError(f"prompt {entry_id}@{version} not found")
        if row.status not in {"reviewed", "active"}:
            raise RegistryAccessError(f"prompt {entry_id}@{version} is not reviewed")
        return ReviewedPrompt(
            prompt_id=row.entry_id,
            version=row.version,
            text=row.content_text,
            reviewed_digest=row.content_digest,
        )

    def _tool_entries(self) -> list[dict[str, Any]]:
        """Project the authoritative governance CapabilityRegistry as read-only entries."""
        items: list[dict[str, Any]] = []
        for cap in self._capabilities.catalog():
            envs = ", ".join(sorted(e.value for e in cap.allowed_environments))
            text = (
                f"Capability: {cap.id}\n"
                f"Description: {cap.description}\n"
                f"Category: {cap.category.value}\n"
                f"Risk: {cap.risk.value}\n"
                f"Network: {cap.network.value}\n"
                f"Requires Human Approval: {cap.requires_human_approval}\n"
                f"Requires Target: {cap.requires_target}\n"
                f"Allowed Environments: {envs}\n"
            )
            items.append(
                {
                    "id": f"tool:{cap.id}",
                    "kind": "tool",
                    "entry_id": cap.id,
                    "version": "1.0.0",
                    "name": cap.id,
                    "description": cap.description,
                    "content_text": text,
                    "metadata": {
                        "category": cap.category.value,
                        "risk": cap.risk.value,
                        "network": cap.network.value,
                        "requires_human_approval": cap.requires_human_approval,
                        "requires_target": cap.requires_target,
                        "allowed_environments": sorted(e.value for e in cap.allowed_environments),
                        "enabled": self._capabilities.is_enabled(cap.id),
                        "managed_by": "policy_capability_registry",
                    },
                    "content_digest": sha256_hex(text.encode("utf-8")),
                    "digest_note": (
                        "SHA-256 verifies byte integrity only, not safety or correctness."
                    ),
                    "trust_level": "governance_catalog",
                    "status": "enabled" if self._capabilities.is_enabled(cap.id) else "disabled",
                    "reviewed_by": "policy.catalog",
                    "reviewed_at": None,
                    "created_by": "policy.catalog",
                    "created_at": None,
                }
            )
        return items

    # --------------------------------------------------------------- mutations
    def _require_editor(self, actor: Principal, *, kind: str, entry_id: str, action: str) -> None:
        allowed = actor.kind is PrincipalKind.HUMAN and (
            actor.has_role(Role.ADMIN) or actor.has_role(Role.REVIEWER)
        )
        if not allowed:
            self._audit.append(
                actor=actor,
                action=AuditAction.REGISTRY_DENIED,
                outcome="denied",
                subject_id=f"{kind}:{entry_id}",
                details={"reason": "insufficient_role", "attempted": action},
            )
            raise RegistryAccessError(
                "Only a human admin or reviewer can modify or review registry entries."
            )

    def create_version(
        self,
        *,
        actor: Principal,
        kind: str,
        entry_id: str,
        version: str,
        name: str,
        description: str,
        content_text: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if kind not in REGISTRY_KINDS:
            raise ValueError(f"Unknown registry kind: {kind}")
        if kind not in MUTABLE_KINDS:
            self._audit.append(
                actor=actor,
                action=AuditAction.REGISTRY_DENIED,
                outcome="denied",
                subject_id=f"{kind}:{entry_id}",
                details={"reason": "tool_registry_is_governance_managed"},
            )
            raise RegistryAccessError(
                "Tool capabilities are managed solely by the governance policy registry."
            )
        self._require_editor(actor, kind=kind, entry_id=entry_id, action="create_version")
        if self._repo.get_version(kind, entry_id, version) is not None:
            raise ValueError(
                f"{kind} '{entry_id}@{version}' already exists; versions are immutable."
            )
        meta = dict(metadata or {})
        meta.pop("grants_authority", None)
        meta.pop("enabled", None)
        if kind == "skill":
            caps = list(meta.get("referenced_capabilities") or [])
            unknown = [c for c in caps if self._capabilities.get(str(c)) is None]
            if unknown:
                raise ValueError(f"Unknown capabilities referenced: {unknown}")
            meta["grants_authority"] = False
        digest = sha256_hex(content_text.encode("utf-8"))
        trust_level = "trusted_instruction" if kind == "prompt" else "reference"
        row = self._repo.create(
            kind=kind,
            entry_id=entry_id,
            version=version,
            name=name,
            description=description,
            content_text=content_text,
            metadata=meta,
            content_digest=digest,
            trust_level=trust_level,
            status="draft",
            created_by=actor.id,
        )
        self._audit.append(
            actor=actor,
            action=AuditAction.REGISTRY_UPDATED,
            outcome="created",
            subject_id=f"{kind}:{entry_id}@{version}",
            details={"digest": digest, "trust_level": trust_level, "status": "draft"},
        )
        return entry_to_dict(row)

    def review_version(
        self,
        *,
        actor: Principal,
        kind: str,
        entry_id: str,
        version: str,
    ) -> dict[str, Any]:
        if kind not in MUTABLE_KINDS:
            raise RegistryAccessError("Tool capabilities cannot be reviewed via this endpoint.")
        is_reviewer = actor.kind is PrincipalKind.HUMAN and (
            actor.has_role(Role.REVIEWER) or actor.has_role(Role.ADMIN)
        )
        if not is_reviewer:
            self._audit.append(
                actor=actor,
                action=AuditAction.REGISTRY_DENIED,
                outcome="denied",
                subject_id=f"{kind}:{entry_id}@{version}",
                details={"reason": "reviewer_role_required"},
            )
            raise RegistryAccessError(
                "Only a human reviewer or admin can approve a registry entry."
            )
        existing = self._repo.get_version(kind, entry_id, version)
        if existing is None:
            raise KeyError(f"{kind} '{entry_id}@{version}' not found")
        if existing.content_digest != sha256_hex(existing.content_text.encode("utf-8")):
            raise RegistryAccessError(
                "Content digest mismatch; refusing to approve tampered entry."
            )
        if (existing.metadata_json or {}).get("derived_from_knowledge") and (
            actor.id == existing.created_by
        ):
            self._audit.append(
                actor=actor,
                action=AuditAction.REGISTRY_DENIED,
                outcome="denied",
                subject_id=f"{kind}:{entry_id}@{version}",
                details={"reason": "knowledge_derived_entries_need_independent_review"},
            )
            raise RegistryAccessError(
                "Knowledge-derived entries must be reviewed by someone other than the proposer."
            )
        updated = self._repo.mark_reviewed(
            kind=kind, entry_id=entry_id, version=version, reviewer_id=actor.id, status="reviewed"
        )
        if updated is None:
            raise KeyError(f"{kind} '{entry_id}@{version}' not found")
        self._audit.append(
            actor=actor,
            action=AuditAction.REGISTRY_REVIEWED,
            outcome="reviewed",
            subject_id=f"{kind}:{entry_id}@{version}",
            details={"digest": updated.content_digest},
        )
        return entry_to_dict(updated)
