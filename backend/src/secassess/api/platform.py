"""Phase 2 Platform composition root: persistence, auth, vault, models, registries."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from secassess.api.auth import TokenService, hash_password
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.engagement import EngagementStatus
from secassess.models.gateway import ModelGateway
from secassess.policy.service import PolicyConfig
from secassess.registries.service import RegistryService
from secassess.security.keys import SigningKey
from secassess.storage.audit_sink import DatabaseAuditLog
from secassess.storage.db import Database, create_database
from secassess.storage.repositories import (
    EngagementRepository,
    ModelConfigRepository,
    ProjectRepository,
    RegistryRepository,
    TaskEventRepository,
    UserRepository,
)
from secassess.storage.secret_vault import DatabaseSecretVault
from secassess.wiring import Core, Keys, build_core


def _load_or_generate_key(identity: str, env_var: str) -> SigningKey:
    raw = os.environ.get(env_var)
    if raw:
        return SigningKey.from_env(identity, env_var)
    return SigningKey.generate(identity)


@dataclass
class Platform:
    db: Database
    core: Core
    audit_log: DatabaseAuditLog
    auth_tokens: TokenService
    vault: DatabaseSecretVault
    model_gateway: ModelGateway
    registries: RegistryService
    users: UserRepository
    projects: ProjectRepository
    engagements: EngagementRepository
    models: ModelConfigRepository
    registry_repo: RegistryRepository
    tasks: TaskEventRepository


def build_platform(
    *,
    database_url: str | None = None,
    config: PolicyConfig | None = None,
    create_tables: bool = True,
    root_dir: Path | None = None,
    seed_registries: bool = True,
) -> Platform:
    """Assemble the complete Phase 2 platform with durable storage and separate keys."""
    db = create_database(database_url, create_tables=create_tables)
    keys = Keys(
        policy=_load_or_generate_key("svc.policy", "SECASSESS_POLICY_KEY"),
        approval=_load_or_generate_key("svc.approval", "SECASSESS_APPROVAL_KEY"),
        audit=_load_or_generate_key("svc.audit", "SECASSESS_AUDIT_KEY"),
    )
    auth_key = _load_or_generate_key("svc.auth", "SECASSESS_AUTH_KEY")
    # Ensure auth identity is distinct from policy, approval, audit identities.
    if auth_key.identity in {keys.policy.identity, keys.approval.identity, keys.audit.identity}:
        raise ValueError("auth identity must be distinct from policy, approval and audit")

    audit_log = DatabaseAuditLog(db, keys.audit)
    core = build_core(config=config or PolicyConfig(), keys=keys, audit=audit_log)
    vault = DatabaseSecretVault(db)
    model_gateway = ModelGateway(vault=vault, audit=audit_log)
    registry_repo = RegistryRepository(db)
    registries = RegistryService(
        repo=registry_repo,
        capabilities=core.capabilities,
        audit=audit_log,
        root_dir=root_dir,
    )
    if seed_registries:
        registries.seed_defaults()

    users = UserRepository(db)
    projects = ProjectRepository(db)
    engagements = EngagementRepository(db)
    models = ModelConfigRepository(db)
    tasks = TaskEventRepository(db)

    # Bootstrap admin account from env when explicitly configured and DB has no users.
    admin_email = os.environ.get("SECASSESS_BOOTSTRAP_ADMIN_EMAIL")
    admin_pw = os.environ.get("SECASSESS_BOOTSTRAP_ADMIN_PASSWORD")
    if admin_email and admin_pw and users.count() == 0:
        users.create(
            email=admin_email,
            display_name=os.environ.get("SECASSESS_BOOTSTRAP_ADMIN_NAME", "Admin"),
            password_hash=hash_password(admin_pw),
            roles=(
                Role.ADMIN,
                Role.ANALYST,
                Role.ENGAGEMENT_APPROVER,
                Role.ACTION_APPROVER,
                Role.REVIEWER,
            ),
        )

    # Hydrate latest engagements into in-memory PolicyService registry on startup.
    _hydrate_engagements(core, engagements)

    return Platform(
        db=db,
        core=core,
        audit_log=audit_log,
        auth_tokens=TokenService(auth_key),
        vault=vault,
        model_gateway=model_gateway,
        registries=registries,
        users=users,
        projects=projects,
        engagements=engagements,
        models=models,
        registry_repo=registry_repo,
        tasks=tasks,
    )


def _hydrate_engagements(core: Core, engagements: EngagementRepository) -> None:
    """Load persisted approved engagements into the policy registry without duplicating audit."""
    for row in engagements.list_all_latest():
        eng = engagements.to_contract(row)
        if core.engagements.get(eng.id) is not None:
            continue
        approver = Principal(
            id=eng.approved_by,
            kind=PrincipalKind.HUMAN,
            roles=frozenset({Role.ENGAGEMENT_APPROVER}),
        )
        # Register directly in internal map to avoid re-auditing historical approvals on restart.
        from secassess.policy.registries import EngagementRecord

        core.engagements._records[eng.id] = EngagementRecord(
            engagement=eng,
            pinned_digest=row.pinned_digest,
            status=EngagementStatus(row.status),
        )
        del approver
