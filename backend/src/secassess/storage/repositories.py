"""Typed storage repositories with explicit project isolation."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, desc, select

from secassess.contracts.common import Role, new_id, utcnow
from secassess.contracts.engagement import (
    ApprovedEngagement,
    DataHandling,
    EngagementScope,
    EngagementStatus,
    Environment,
    ExecutionBudget,
)
from secassess.contracts.project import DataClassification, Project
from secassess.security.redaction import redact_text, redact_value

from .db import Database
from .orm import (
    EngagementRow,
    ModelConfigRow,
    ProjectMemberRow,
    ProjectRow,
    RegistryEntryRow,
    RevokedTokenRow,
    TaskEventRow,
    TaskRow,
    UserRow,
)


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _utc_opt(dt: datetime | None) -> datetime | None:
    return _utc(dt) if dt is not None else None


class UserRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def count(self) -> int:
        with self._db.session() as sess:
            return len(sess.execute(select(UserRow.id)).scalars().all())

    def get_by_id(self, user_id: str) -> UserRow | None:
        with self._db.session() as sess:
            return sess.get(UserRow, user_id)

    def set_roles(self, user_id: str, roles: Sequence[Role]) -> UserRow | None:
        return _set_user_roles(self._db, user_id, roles)

    # ---- Phase 9: session revocation and account state (ADR-049)
    def revoke_token(self, jti: str, user_id: str, exp: int) -> None:
        with self._db.session() as sess:
            if sess.get(RevokedTokenRow, jti) is None:
                sess.add(RevokedTokenRow(
                    jti=jti, user_id=user_id, revoked_at=datetime.now(UTC),
                    expires_at=datetime.fromtimestamp(exp, UTC)))

    def is_token_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        with self._db.session() as sess:
            return sess.get(RevokedTokenRow, jti) is not None

    def purge_expired_revocations(self) -> int:
        with self._db.session() as sess:
            res = sess.execute(delete(RevokedTokenRow).where(
                RevokedTokenRow.expires_at < datetime.now(UTC)))
            return int(getattr(res, "rowcount", 0) or 0)

    def revoke_sessions(self, user_id: str) -> UserRow | None:
        """Invalidate every token issued to the user up to now."""
        with self._db.session() as sess:
            row = sess.get(UserRow, user_id)
            if row is None:
                return None
            row.sessions_valid_after = datetime.now(UTC)
            return row

    def set_active(self, user_id: str, active: bool) -> UserRow | None:
        with self._db.session() as sess:
            row = sess.get(UserRow, user_id)
            if row is None:
                return None
            row.is_active = active
            if not active:
                row.sessions_valid_after = datetime.now(UTC)
            return row

    def list_all(self) -> list[UserRow]:
        return _list_users(self._db)

    def get_by_email(self, email: str) -> UserRow | None:
        norm = email.strip().lower()
        with self._db.session() as sess:
            return sess.execute(select(UserRow).where(UserRow.email == norm)).scalar_one_or_none()

    def create(
        self,
        *,
        email: str,
        display_name: str,
        password_hash: str,
        roles: Sequence[Role],
    ) -> UserRow:
        norm = email.strip().lower()
        row = UserRow(
            id=new_id("usr"),
            email=norm,
            display_name=display_name.strip(),
            password_hash=password_hash,
            roles=[r.value for r in roles],
            is_active=True,
            created_at=utcnow(),
        )
        with self._db.session() as sess:
            sess.add(row)
            return row


def _set_user_roles(db: Database, user_id: str, roles: Sequence[Role]) -> UserRow | None:
    with db.session() as sess:
        row = sess.get(UserRow, user_id)
        if row is None:
            return None
        row.roles = [r.value for r in roles]
        return row


def _list_users(db: Database) -> list[UserRow]:
    with db.session() as sess:
        return list(sess.execute(select(UserRow).order_by(UserRow.created_at)).scalars().all())


class ProjectRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def create(
        self,
        *,
        name: str,
        description: str,
        owner_id: str,
        classification: DataClassification,
        external_processing_allowed: bool,
        namespace: str | None = None,
    ) -> ProjectRow:
        now = utcnow()
        pid = new_id("prj")
        ns = namespace or f"ns-{pid[4:16]}"
        row = ProjectRow(
            id=pid,
            name=name.strip(),
            description=description.strip(),
            owner_id=owner_id,
            classification=classification.value,
            namespace=ns,
            external_processing_allowed=external_processing_allowed,
            created_at=now,
            updated_at=now,
        )
        owner_member = ProjectMemberRow(
            id=new_id("mem"),
            project_id=pid,
            user_id=owner_id,
            roles=[Role.ANALYST.value, Role.ADMIN.value, Role.ENGAGEMENT_APPROVER.value],
            created_at=now,
        )
        with self._db.session() as sess:
            sess.add(row)
            sess.flush()
            sess.add(owner_member)
            return row

    def to_contract(self, row: ProjectRow) -> Project:
        return Project(
            id=row.id,
            name=row.name,
            owner_id=row.owner_id,
            classification=DataClassification(row.classification),
            namespace=row.namespace,
            external_processing_allowed=row.external_processing_allowed,
            created_at=_utc(row.created_at),
        )

    def list_for_user(self, user_id: str, *, is_global_admin: bool = False) -> list[ProjectRow]:
        with self._db.session() as sess:
            if is_global_admin:
                stmt = select(ProjectRow).order_by(desc(ProjectRow.updated_at))
            else:
                stmt = (
                    select(ProjectRow)
                    .join(ProjectMemberRow, ProjectMemberRow.project_id == ProjectRow.id)
                    .where(ProjectMemberRow.user_id == user_id)
                    .order_by(desc(ProjectRow.updated_at))
                )
            return list(sess.execute(stmt).scalars().all())

    def get_for_user(
        self, project_id: str, user_id: str, *, is_global_admin: bool = False
    ) -> ProjectRow | None:
        with self._db.session() as sess:
            row = sess.get(ProjectRow, project_id)
            if row is None:
                return None
            if is_global_admin or row.owner_id == user_id:
                return row
            member = sess.execute(
                select(ProjectMemberRow).where(
                    ProjectMemberRow.project_id == project_id,
                    ProjectMemberRow.user_id == user_id,
                )
            ).scalar_one_or_none()
            return row if member is not None else None

    def get_by_id(self, project_id: str) -> ProjectRow | None:
        with self._db.session() as sess:
            return sess.get(ProjectRow, project_id)

    def update(
        self,
        project_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        classification: DataClassification | None = None,
        external_processing_allowed: bool | None = None,
    ) -> ProjectRow | None:
        with self._db.session() as sess:
            row = sess.get(ProjectRow, project_id)
            if row is None:
                return None
            if name is not None:
                row.name = name.strip()
            if description is not None:
                row.description = description.strip()
            if classification is not None:
                row.classification = classification.value
            if external_processing_allowed is not None:
                row.external_processing_allowed = external_processing_allowed
            row.updated_at = utcnow()
            return row

    def list_members(self, project_id: str) -> list[tuple[ProjectMemberRow, UserRow]]:
        with self._db.session() as sess:
            stmt = (
                select(ProjectMemberRow, UserRow)
                .join(UserRow, UserRow.id == ProjectMemberRow.user_id)
                .where(ProjectMemberRow.project_id == project_id)
            )
            return list(sess.execute(stmt).tuples().all())

    def add_member(
        self, *, project_id: str, user_id: str, roles: Sequence[Role]
    ) -> ProjectMemberRow:
        with self._db.session() as sess:
            existing = sess.execute(
                select(ProjectMemberRow).where(
                    ProjectMemberRow.project_id == project_id,
                    ProjectMemberRow.user_id == user_id,
                )
            ).scalar_one_or_none()
            if existing is not None:
                existing.roles = [r.value for r in roles]
                return existing
            row = ProjectMemberRow(
                id=new_id("mem"),
                project_id=project_id,
                user_id=user_id,
                roles=[r.value for r in roles],
                created_at=utcnow(),
            )
            sess.add(row)
            return row


class EngagementRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(
        self,
        *,
        engagement: ApprovedEngagement,
        pinned_digest: str,
        status: EngagementStatus,
        target_url: str,
        task_categories: Sequence[str],
    ) -> EngagementRow:
        row = EngagementRow(
            pk=f"{engagement.id}@{engagement.version}",
            id=engagement.id,
            version=engagement.version,
            project_id=engagement.project_id,
            name=engagement.name,
            target_url=target_url,
            authorization_reference=engagement.authorization_reference,
            environment=engagement.environment.value,
            scope_json=engagement.scope.model_dump(mode="json"),
            allowed_capabilities_json=sorted(engagement.allowed_capabilities),
            extra_approval_capabilities_json=sorted(engagement.extra_approval_capabilities),
            task_categories_json=list(task_categories),
            budget_json=engagement.budget.model_dump(mode="json"),
            data_handling_json=engagement.data_handling.model_dump(mode="json"),
            window_start=engagement.window_start,
            window_end=engagement.window_end,
            approved_by=engagement.approved_by,
            approved_at=engagement.approved_at,
            pinned_digest=pinned_digest,
            status=status.value,
        )
        with self._db.session() as sess:
            sess.add(row)
            return row

    def list_for_project(self, project_id: str) -> list[EngagementRow]:
        with self._db.session() as sess:
            stmt = (
                select(EngagementRow)
                .where(EngagementRow.project_id == project_id)
                .order_by(desc(EngagementRow.approved_at), desc(EngagementRow.version))
            )
            return list(sess.execute(stmt).scalars().all())

    def get_for_project(self, project_id: str, engagement_id: str) -> EngagementRow | None:
        with self._db.session() as sess:
            stmt = (
                select(EngagementRow)
                .where(
                    EngagementRow.project_id == project_id,
                    EngagementRow.id == engagement_id,
                )
                .order_by(desc(EngagementRow.version))
                .limit(1)
            )
            return sess.execute(stmt).scalar_one_or_none()

    def update_status(
        self, project_id: str, engagement_id: str, status: EngagementStatus
    ) -> EngagementRow | None:
        with self._db.session() as sess:
            stmt = (
                select(EngagementRow)
                .where(
                    EngagementRow.project_id == project_id,
                    EngagementRow.id == engagement_id,
                )
                .order_by(desc(EngagementRow.version))
                .limit(1)
            )
            row = sess.execute(stmt).scalar_one_or_none()
            if row is None:
                return None
            if EngagementStatus(row.status) is EngagementStatus.REVOKED:
                raise PermissionError("revoked engagements cannot be reactivated")
            row.status = status.value
            return row

    def list_all_latest(self) -> list[EngagementRow]:
        with self._db.session() as sess:
            rows = (
                sess.execute(
                    select(EngagementRow).order_by(
                        EngagementRow.id.asc(), EngagementRow.version.asc()
                    )
                )
                .scalars()
                .all()
            )
            latest: dict[str, EngagementRow] = {}
            for r in rows:
                latest[r.id] = r
            return list(latest.values())

    @staticmethod
    def to_contract(row: EngagementRow) -> ApprovedEngagement:
        return ApprovedEngagement(
            id=row.id,
            version=row.version,
            project_id=row.project_id,
            name=row.name,
            authorization_reference=row.authorization_reference,
            environment=Environment(row.environment),
            scope=EngagementScope.model_validate(row.scope_json),
            allowed_capabilities=frozenset(row.allowed_capabilities_json),
            extra_approval_capabilities=frozenset(row.extra_approval_capabilities_json),
            budget=ExecutionBudget.model_validate(row.budget_json),
            data_handling=DataHandling.model_validate(row.data_handling_json),
            window_start=_utc(row.window_start),
            window_end=_utc(row.window_end),
            approved_by=row.approved_by,
            approved_at=_utc(row.approved_at),
        )


class ModelConfigRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def list_for_project(self, project_id: str) -> list[ModelConfigRow]:
        with self._db.session() as sess:
            stmt = (
                select(ModelConfigRow)
                .where(ModelConfigRow.project_id == project_id)
                .order_by(desc(ModelConfigRow.is_default), desc(ModelConfigRow.updated_at))
            )
            return list(sess.execute(stmt).scalars().all())

    def get_for_project(self, project_id: str, config_id: str) -> ModelConfigRow | None:
        with self._db.session() as sess:
            return sess.execute(
                select(ModelConfigRow).where(
                    ModelConfigRow.project_id == project_id,
                    ModelConfigRow.id == config_id,
                )
            ).scalar_one_or_none()

    def create(
        self,
        *,
        project_id: str,
        provider: str,
        model_name: str,
        display_name: str,
        base_url: str | None,
        api_version: str | None,
        secret_ref_id: str | None,
        is_default: bool,
        enabled: bool,
        settings: dict[str, Any],
        created_by: str,
    ) -> ModelConfigRow:
        now = utcnow()
        with self._db.session() as sess:
            if is_default:
                existing_defaults = (
                    sess.execute(
                        select(ModelConfigRow).where(
                            ModelConfigRow.project_id == project_id,
                            ModelConfigRow.is_default.is_(True),
                        )
                    )
                    .scalars()
                    .all()
                )
                for r in existing_defaults:
                    r.is_default = False
            row = ModelConfigRow(
                id=new_id("mdl"),
                project_id=project_id,
                provider=provider,
                model_name=model_name.strip(),
                display_name=display_name.strip(),
                base_url=base_url.strip().rstrip("/") if base_url else None,
                api_version=api_version.strip() if api_version else None,
                secret_ref_id=secret_ref_id,
                is_default=is_default,
                enabled=enabled,
                settings_json=settings,
                created_by=created_by,
                created_at=now,
                updated_at=now,
            )
            sess.add(row)
            return row

    def update(
        self,
        project_id: str,
        config_id: str,
        *,
        model_name: str | None = None,
        display_name: str | None = None,
        base_url: str | None = None,
        clear_base_url: bool = False,
        api_version: str | None = None,
        secret_ref_id: str | None = None,
        clear_secret: bool = False,
        is_default: bool | None = None,
        enabled: bool | None = None,
        settings: dict[str, Any] | None = None,
    ) -> ModelConfigRow | None:
        with self._db.session() as sess:
            row = sess.execute(
                select(ModelConfigRow).where(
                    ModelConfigRow.project_id == project_id,
                    ModelConfigRow.id == config_id,
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            if is_default is True:
                others = (
                    sess.execute(
                        select(ModelConfigRow).where(
                            ModelConfigRow.project_id == project_id,
                            ModelConfigRow.is_default.is_(True),
                            ModelConfigRow.id != config_id,
                        )
                    )
                    .scalars()
                    .all()
                )
                for other in others:
                    other.is_default = False
            if model_name is not None:
                row.model_name = model_name.strip()
            if display_name is not None:
                row.display_name = display_name.strip()
            if clear_base_url:
                row.base_url = None
            elif base_url is not None:
                row.base_url = base_url.strip().rstrip("/") or None
            if api_version is not None:
                row.api_version = api_version.strip() or None
            if clear_secret:
                row.secret_ref_id = None
            elif secret_ref_id is not None:
                row.secret_ref_id = secret_ref_id
            if is_default is not None:
                row.is_default = is_default
            if enabled is not None:
                row.enabled = enabled
            if settings is not None:
                row.settings_json = settings
            row.updated_at = utcnow()
            return row

    def record_test_result(
        self,
        project_id: str,
        config_id: str,
        *,
        status: str,
        latency_ms: int,
        error: str | None,
        preview: str | None,
    ) -> ModelConfigRow | None:
        clean_err = redact_text(error)[0] if error else None
        clean_preview = redact_text(preview)[0][:400] if preview else None
        with self._db.session() as sess:
            row = sess.execute(
                select(ModelConfigRow).where(
                    ModelConfigRow.project_id == project_id,
                    ModelConfigRow.id == config_id,
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            row.last_tested_at = utcnow()
            row.last_test_status = status
            row.last_test_latency_ms = latency_ms
            row.last_test_error = clean_err
            row.last_test_preview = clean_preview
            row.updated_at = utcnow()
            return row

    def delete(self, project_id: str, config_id: str) -> str | None:
        """Delete config and return associated secret_ref_id (if any) for cleanup."""
        with self._db.session() as sess:
            row = sess.execute(
                select(ModelConfigRow).where(
                    ModelConfigRow.project_id == project_id,
                    ModelConfigRow.id == config_id,
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            secret_ref = row.secret_ref_id
            sess.delete(row)
            return secret_ref


class RegistryRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def list_by_kind(self, kind: str) -> list[RegistryEntryRow]:
        with self._db.session() as sess:
            stmt = (
                select(RegistryEntryRow)
                .where(RegistryEntryRow.kind == kind)
                .order_by(RegistryEntryRow.entry_id.asc(), desc(RegistryEntryRow.created_at))
            )
            return list(sess.execute(stmt).scalars().all())

    def get_versions(self, kind: str, entry_id: str) -> list[RegistryEntryRow]:
        with self._db.session() as sess:
            stmt = (
                select(RegistryEntryRow)
                .where(
                    RegistryEntryRow.kind == kind,
                    RegistryEntryRow.entry_id == entry_id,
                )
                .order_by(desc(RegistryEntryRow.created_at))
            )
            return list(sess.execute(stmt).scalars().all())

    def get_version(self, kind: str, entry_id: str, version: str) -> RegistryEntryRow | None:
        with self._db.session() as sess:
            return sess.execute(
                select(RegistryEntryRow).where(
                    RegistryEntryRow.kind == kind,
                    RegistryEntryRow.entry_id == entry_id,
                    RegistryEntryRow.version == version,
                )
            ).scalar_one_or_none()

    def create(
        self,
        *,
        kind: str,
        entry_id: str,
        version: str,
        name: str,
        description: str,
        content_text: str,
        metadata: dict[str, Any],
        content_digest: str,
        trust_level: str,
        status: str,
        created_by: str,
        reviewed_by: str | None = None,
        reviewed_at: datetime | None = None,
    ) -> RegistryEntryRow:
        row = RegistryEntryRow(
            id=new_id("reg"),
            kind=kind,
            entry_id=entry_id,
            version=version,
            name=name.strip(),
            description=description.strip(),
            content_text=content_text,
            metadata_json=metadata,
            content_digest=content_digest,
            trust_level=trust_level,
            status=status,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            created_by=created_by,
            created_at=utcnow(),
        )
        with self._db.session() as sess:
            sess.add(row)
            return row

    def mark_reviewed(
        self,
        *,
        kind: str,
        entry_id: str,
        version: str,
        reviewer_id: str,
        status: str = "reviewed",
    ) -> RegistryEntryRow | None:
        with self._db.session() as sess:
            row = sess.execute(
                select(RegistryEntryRow).where(
                    RegistryEntryRow.kind == kind,
                    RegistryEntryRow.entry_id == entry_id,
                    RegistryEntryRow.version == version,
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            row.status = status
            row.reviewed_by = reviewer_id
            row.reviewed_at = utcnow()
            return row


class TaskEventRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def create_task(
        self,
        *,
        project_id: str,
        engagement_id: str | None,
        title: str,
        category: str,
        status: str,
        message: str,
        created_by: str,
    ) -> TaskRow:
        now = utcnow()
        clean_msg = redact_text(message)[0]
        row = TaskRow(
            id=new_id("tsk"),
            project_id=project_id,
            engagement_id=engagement_id,
            title=title.strip(),
            category=category,
            status=status,
            current_message=clean_msg,
            created_by=created_by,
            created_at=now,
            updated_at=now,
        )
        with self._db.session() as sess:
            sess.add(row)
            return row

    def update_task(self, task_id: str, *, status: str, message: str) -> TaskRow | None:
        clean_msg = redact_text(message)[0]
        with self._db.session() as sess:
            row = sess.get(TaskRow, task_id)
            if row is None:
                return None
            row.status = status
            row.current_message = clean_msg
            row.updated_at = utcnow()
            return row

    def append_event(
        self,
        *,
        project_id: str,
        task_id: str | None,
        event_type: str,
        status: str,
        message: str,
        actor_id: str,
        details: dict[str, Any] | None = None,
    ) -> TaskEventRow:
        clean_msg = redact_text(message)[0]
        clean_details = redact_value(details or {})
        row = TaskEventRow(
            event_id=new_id("evt"),
            project_id=project_id,
            task_id=task_id,
            event_type=event_type,
            status=status,
            message=clean_msg,
            actor_id=actor_id,
            details_json=clean_details,
            created_at=utcnow(),
        )
        with self._db.session() as sess:
            sess.add(row)
            return row

    def list_tasks(self, project_id: str) -> list[TaskRow]:
        with self._db.session() as sess:
            stmt = (
                select(TaskRow)
                .where(TaskRow.project_id == project_id)
                .order_by(desc(TaskRow.updated_at))
            )
            return list(sess.execute(stmt).scalars().all())

    def list_events(
        self, project_id: str, *, after_seq: int = 0, limit: int = 100
    ) -> list[TaskEventRow]:
        with self._db.session() as sess:
            stmt = (
                select(TaskEventRow)
                .where(TaskEventRow.project_id == project_id, TaskEventRow.seq > after_seq)
                .order_by(TaskEventRow.seq.asc())
                .limit(limit)
            )
            return list(sess.execute(stmt).scalars().all())

    @staticmethod
    def task_to_dict(row: TaskRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "project_id": row.project_id,
            "engagement_id": row.engagement_id,
            "title": row.title,
            "category": row.category,
            "status": row.status,
            "current_message": row.current_message,
            "created_by": row.created_by,
            "created_at": _utc(row.created_at).isoformat(),
            "updated_at": _utc(row.updated_at).isoformat(),
        }

    @staticmethod
    def event_to_dict(row: TaskEventRow) -> dict[str, Any]:
        return {
            "seq": row.seq,
            "event_id": row.event_id,
            "project_id": row.project_id,
            "task_id": row.task_id,
            "event_type": row.event_type,
            "status": row.status,
            "message": row.message,
            "actor_id": row.actor_id,
            "details": row.details_json,
            "created_at": _utc(row.created_at).isoformat(),
        }
