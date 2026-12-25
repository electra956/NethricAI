"""Phase 2 Platform composition root: persistence, auth, vault, models, registries."""

from __future__ import annotations

import dataclasses
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet

from secassess.api.auth import LoginThrottle, TokenService, hash_password
from secassess.browser.driver import BrowserDriver
from secassess.browser.workspace import BrowserWorkspace, WorkspaceConfig
from secassess.contracts.audit import AuditAction
from secassess.contracts.common import Principal, PrincipalKind, Role
from secassess.contracts.engagement import EngagementStatus, Environment
from secassess.coverage.catalog_loader import baseline_catalog
from secassess.coverage.service import CoverageService
from secassess.intelligence.assignments import AgentModelService
from secassess.intelligence.client import LlmCallStore, StructuredModelClient
from secassess.intelligence.specialist import wrap_agents
from secassess.knowledge.embeddings import EmbeddingAdapter, HashingEmbedder
from secassess.knowledge.graph import KnowledgeGraph
from secassess.knowledge.grounding import GroundingService
from secassess.knowledge.hub import KnowledgeHub
from secassess.knowledge.memory import MemoryService
from secassess.knowledge.skills import SkillProposalService
from secassess.mapping.service import MappingService
from secassess.models.gateway import ModelGateway
from secassess.orchestrator.engine import Orchestrator
from secassess.orchestrator.prompt_builder import PromptBuilder
from secassess.orchestrator.tracing import tracer_factory_from_env
from secassess.policy.service import PolicyConfig
from secassess.recon.agent import ReconAgent
from secassess.recon.recorder import ObservationRecorder
from secassess.registries.service import RegistryService
from secassess.reporting.service import ReportService
from secassess.review.findings import FindingService
from secassess.review.specialists import DEFAULT_AGENTS
from secassess.review.waves import PacketBuilder, ReviewWaveRunner
from secassess.security import egress
from secassess.security.deployment import DeploymentSettings, ProductionConfigError
from secassess.security.keys import SigningKey
from secassess.storage.audit_sink import DatabaseAuditLog
from secassess.storage.db import Database, create_database
from secassess.storage.mapping_repositories import (
    DatabaseCorrectionStore,
    DatabaseCoverageStore,
)
from secassess.storage.recon_repositories import (
    DatabaseBlobStore,
    DatabaseEvidenceIndex,
    DatabaseObservationStore,
)
from secassess.storage.repositories import (
    EngagementRepository,
    ModelConfigRepository,
    ProjectRepository,
    RegistryRepository,
    TaskEventRepository,
    UserRepository,
)
from secassess.storage.secret_vault import DatabaseSecretVault, derive_fernet_key
from secassess.wiring import Core, Keys, build_core
from secassess.workflow.events import WorkflowEventStore


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def policy_config_from_env() -> PolicyConfig:
    """Workers stay disabled unless the deployment explicitly opts in (ADR-015)."""
    return PolicyConfig(workers_enabled=_env_flag("SECASSESS_WORKERS_ENABLED"))


def _driver_factory_from_env() -> Callable[[], BrowserDriver] | None:
    if os.environ.get("SECASSESS_BROWSER_DRIVER", "").strip().lower() != "playwright":
        return None

    def factory() -> BrowserDriver:
        # Imported lazily: playwright is an optional extra confined to secassess.workers.
        from secassess.workers.playwright_driver import PlaywrightDriver

        return PlaywrightDriver(
            headless=not _env_flag("SECASSESS_BROWSER_HEADED"),
            egress_proxy=os.environ.get("SECASSESS_EGRESS_PROXY") or None,
        )

    return factory


def _checkpoint_path(db: Database) -> str:
    """LangGraph checkpoint store: env override, else next to a SQLite database file."""
    env = os.environ.get("SECASSESS_CHECKPOINT_PATH")
    if env:
        return env
    url = db.engine.url
    if url.get_backend_name() == "sqlite" and url.database and url.database != ":memory:":
        return url.database + ".checkpoints"
    return "secassess_checkpoints.db"


def embedder_from_env() -> EmbeddingAdapter:
    """Local deterministic embeddings unless a provider is explicitly configured (ADR-027)."""
    provider = os.environ.get("SECASSESS_EMBEDDING_PROVIDER", "local").strip().lower()
    if provider in {"", "local"}:
        return HashingEmbedder(int(os.environ.get("SECASSESS_EMBEDDING_DIM", "512")))
    from secassess.models.embeddings import HttpEmbeddingAdapter

    return HttpEmbeddingAdapter(
        provider=provider,
        base_url=os.environ["SECASSESS_EMBEDDING_BASE_URL"],
        model=os.environ["SECASSESS_EMBEDDING_MODEL"],
        api_key=os.environ.get("SECASSESS_EMBEDDING_API_KEY") or None,
    )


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
    observations: DatabaseObservationStore
    evidence_index: DatabaseEvidenceIndex
    recorder: ObservationRecorder
    recon: ReconAgent
    mapping: MappingService
    coverage: CoverageService
    knowledge: KnowledgeHub
    knowledge_graph: KnowledgeGraph
    grounding: GroundingService
    memory: MemoryService
    skills: SkillProposalService
    orchestrator: Orchestrator
    findings: FindingService
    review_waves: ReviewWaveRunner
    reports: ReportService
    workflow_events: WorkflowEventStore
    agent_models: AgentModelService
    llm_calls: LlmCallStore
    llm: StructuredModelClient
    deployment: DeploymentSettings
    login_throttle: LoginThrottle
    browser_driver_factory: Callable[[], BrowserDriver] | None = None
    workspace_config: WorkspaceConfig | None = None
    _workspace: BrowserWorkspace | None = None
    _ws_lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def workspace(self) -> BrowserWorkspace | None:
        return self._workspace

    def ensure_workspace(self) -> BrowserWorkspace | None:
        """Create the browser workspace on first use; None if no driver is configured."""
        with self._ws_lock:
            if self._workspace is None and self.browser_driver_factory is not None:
                self._workspace = BrowserWorkspace(
                    core=self.core,
                    recorder=self.recorder,
                    driver=self.browser_driver_factory(),
                    vault=self.vault,
                    config=self.workspace_config,
                )
            return self._workspace


def build_platform(
    *,
    database_url: str | None = None,
    config: PolicyConfig | None = None,
    create_tables: bool = True,
    root_dir: Path | None = None,
    seed_registries: bool = True,
    browser_driver_factory: Callable[[], BrowserDriver] | None = None,
    workspace_config: WorkspaceConfig | None = None,
    embedder: EmbeddingAdapter | None = None,
    checkpoint_path: str | None = None,
    deployment: DeploymentSettings | None = None,
) -> Platform:
    """Assemble the complete Phase 2 platform with durable storage and separate keys."""
    deployment = deployment or DeploymentSettings.from_env()
    if database_url:
        deployment = dataclasses.replace(deployment, database_url=database_url)
    problems = deployment.production_problems()
    if problems:  # fail closed before touching storage or generating keys (ADR-047)
        raise ProductionConfigError("unsafe production configuration: " + "; ".join(problems))
    egress.configure(deployment)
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
    evidence_index = DatabaseEvidenceIndex(db)
    core = build_core(
        config=config or policy_config_from_env(),
        keys=keys,
        audit=audit_log,
        blob_store=DatabaseBlobStore(db),
        evidence_index=evidence_index,
    )
    # A kill switch engaged before a restart stays engaged (ADR-050): it is released only
    # by an explicit, audited operator action while the service is stopped.
    last_kill = audit_log.latest(AuditAction.KILL_SWITCH)
    if last_kill is not None and last_kill.outcome == "engaged":
        core.cancellation.kill_all()
    def _project_of(engagement_id: str) -> str | None:
        rec = core.engagements.get(engagement_id)
        return rec.engagement.project_id if rec else None

    workflow_events = WorkflowEventStore(db=db, project_of=_project_of)
    audit_log.add_listener(workflow_events.on_audit)
    observations = DatabaseObservationStore(db)
    recorder = ObservationRecorder(evidence=core.evidence, store=observations, audit=audit_log)
    recon = ReconAgent(core, recorder)
    mapping = MappingService(
        observations=observations,
        evidence=core.evidence,
        corrections=DatabaseCorrectionStore(db),
        audit=audit_log,
    )

    def _environment_of(engagement_id: str) -> Environment | None:
        rec = core.engagements.get(engagement_id)
        return rec.engagement.environment if rec else None

    coverage = CoverageService(
        mapping=mapping,
        catalog=baseline_catalog,
        store=DatabaseCoverageStore(db),
        evidence=core.evidence,
        audit=audit_log,
        environment_of=_environment_of,
    )
    projects_for_ext = ProjectRepository(db)

    def _external_ok(project_id: str | None) -> bool:
        row = projects_for_ext.get_by_id(project_id) if project_id else None
        return bool(row and row.external_processing_allowed)

    master = os.environ.get("SECASSESS_MASTER_KEY")
    knowledge = KnowledgeHub(
        db=db,
        audit=audit_log,
        embedder=embedder or embedder_from_env(),
        blob_key=(derive_fernet_key("knowledge-blobs:" + master) if master
                  else Fernet.generate_key()),
        external_processing_allowed=_external_ok,
    )
    knowledge_graph = KnowledgeGraph(db=db, hub=knowledge, audit=audit_log)
    knowledge_graph.seed_from_catalog(baseline_catalog())
    grounding = GroundingService(hub=knowledge, graph=knowledge_graph, catalog=baseline_catalog)

    def _trace_allowed(authz: Any) -> bool:
        rec = core.engagements.get(authz.engagement_id)
        return bool(rec and rec.engagement.data_handling.trace_export_allowed)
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

    prompt_builder = PromptBuilder(registries=registries, hub=knowledge)
    findings = FindingService(db=db, audit=audit_log, evidence=core.evidence,
                              observations=observations, mapping=mapping,
                              engagements=core.engagements)
    # Phase 11.1: specialists stay rule-based unless an administrator assigns a model.
    agent_models = AgentModelService(db)
    llm_calls = LlmCallStore(db)
    llm = StructuredModelClient(gateway=model_gateway, calls=llm_calls, core=core,
                                audit=audit_log, project_external_ok=_external_ok,
                                events=workflow_events.emit)
    review_waves = ReviewWaveRunner(
        core=core, findings=findings, audit=audit_log,
        packets=PacketBuilder(mapping=mapping, observations=observations,
                              evidence=core.evidence, grounding=grounding,
                              prompts=prompt_builder),
        agents=wrap_agents(DEFAULT_AGENTS, assignments=agent_models, client=llm,
                           prompts=prompt_builder),
        events=workflow_events.emit)

    return Platform(
        db=db,
        core=core,
        audit_log=audit_log,
        auth_tokens=TokenService(auth_key, ttl=timedelta(hours=deployment.session_hours)),
        vault=vault,
        model_gateway=model_gateway,
        registries=registries,
        users=users,
        projects=projects,
        engagements=engagements,
        models=models,
        registry_repo=registry_repo,
        tasks=tasks,
        observations=observations,
        evidence_index=evidence_index,
        recorder=recorder,
        recon=recon,
        mapping=mapping,
        coverage=coverage,
        knowledge=knowledge,
        knowledge_graph=knowledge_graph,
        grounding=grounding,
        memory=MemoryService(db=db, evidence=core.evidence, audit=audit_log),
        skills=SkillProposalService(hub=knowledge, registries=registries, audit=audit_log),
        orchestrator=Orchestrator(
            db=db, core=core, recon=recon, mapping=mapping, coverage=coverage, hub=knowledge,
            grounding=grounding, prompts=prompt_builder,
            checkpoint_path=checkpoint_path or _checkpoint_path(db),
            audit=audit_log, tracer_factory=tracer_factory_from_env(_trace_allowed),
            events=workflow_events.emit,
        ),
        findings=findings,
        review_waves=review_waves,
        reports=ReportService(db=db, core=core, audit=audit_log, findings=findings,
                              coverage=coverage, mapping=mapping, observations=observations,
                              evidence=core.evidence, registries=registries,
                              engagements=engagements, projects=projects),
        workflow_events=workflow_events,
        agent_models=agent_models,
        llm_calls=llm_calls,
        llm=llm,
        deployment=deployment,
        login_throttle=LoginThrottle(deployment.login_max_failures,
                                     deployment.login_window_seconds),
        browser_driver_factory=browser_driver_factory or _driver_factory_from_env(),
        workspace_config=workspace_config,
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
