"""Per-agent model assignment and model state (Phase 11.1).

Every agent is rule-based unless an administrator assigns it a model. An assignment either
inherits the project default model or names one model configuration of the *same* project.
Only the 11 specialist review agents are model-capable in this phase.

States shown to users:

* ``rule_based``          no model assigned; fixed rules only;
* ``connected``           assigned model's last connection test passed;
* ``configured_untested`` assigned model has never been tested;
* ``unavailable``         assigned model is missing, disabled, or failed its last test.

Only ``connected`` and ``configured_untested`` models are called. Anything else falls back
to the agent's rules, and the fallback is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import select

from secassess.contracts.assessment import SpecialistDomain
from secassess.contracts.common import new_id, utcnow
from secassess.storage.db import Database
from secassess.storage.orm import AgentModelAssignmentRow, ModelConfigRow

from .schemas import ModelSettings


class AssignmentMode(StrEnum):
    RULES = "rules"
    INHERIT = "inherit"  # use the project's default model configuration
    EXPLICIT = "explicit"  # use the named model configuration


class ModelState(StrEnum):
    RULE_BASED = "rule_based"
    CONNECTED = "connected"
    CONFIGURED_UNTESTED = "configured_untested"
    UNAVAILABLE = "unavailable"


def specialist_agent_ids() -> tuple[str, ...]:
    """Model-capable agents: workflow node ids of the specialist reviewers."""
    return tuple(f"specialist.{d.value}" for d in SpecialistDomain)


@dataclass(frozen=True)
class Resolution:
    agent_id: str
    mode: AssignmentMode
    state: ModelState
    reason: str
    config: ModelConfigRow | None
    settings: ModelSettings

    @property
    def usable(self) -> bool:
        return self.config is not None and self.state in {
            ModelState.CONNECTED, ModelState.CONFIGURED_UNTESTED}


class AssignmentError(ValueError):
    pass


class AgentModelService:
    def __init__(self, db: Database) -> None:
        self._db = db

    # ------------------------------------------------------------------ reads
    def _assignment(self, project_id: str, agent_id: str) -> AgentModelAssignmentRow | None:
        with self._db.session() as s:
            return s.scalar(select(AgentModelAssignmentRow).where(
                AgentModelAssignmentRow.project_id == project_id,
                AgentModelAssignmentRow.agent_id == agent_id))

    def _config(self, project_id: str, config_id: str) -> ModelConfigRow | None:
        with self._db.session() as s:
            return s.scalar(select(ModelConfigRow).where(
                ModelConfigRow.project_id == project_id, ModelConfigRow.id == config_id))

    def _default(self, project_id: str) -> ModelConfigRow | None:
        with self._db.session() as s:
            return s.scalar(select(ModelConfigRow).where(
                ModelConfigRow.project_id == project_id,
                ModelConfigRow.is_default.is_(True)).limit(1))

    def resolve(self, project_id: str, agent_id: str) -> Resolution:
        row = self._assignment(project_id, agent_id)
        mode = AssignmentMode(row.mode) if row else AssignmentMode.RULES
        if mode is AssignmentMode.RULES or agent_id not in specialist_agent_ids():
            return Resolution(agent_id, AssignmentMode.RULES, ModelState.RULE_BASED,
                              "Fixed rules; no model assigned.", None, ModelSettings())
        if mode is AssignmentMode.INHERIT:
            cfg = self._default(project_id)
            missing = "No default model is configured for this project."
        else:
            cfg = self._config(project_id, row.config_id) if row and row.config_id else None
            missing = "The assigned model configuration no longer exists."
        if cfg is None:
            return Resolution(agent_id, mode, ModelState.UNAVAILABLE, missing, None,
                              ModelSettings())
        settings = ModelSettings.from_json(cfg.settings_json)
        label = f"{cfg.provider} / {cfg.model_name}"
        if not cfg.enabled:
            return Resolution(agent_id, mode, ModelState.UNAVAILABLE,
                              f"{label} is disabled.", cfg, settings)
        if cfg.last_test_status is None:
            return Resolution(agent_id, mode, ModelState.CONFIGURED_UNTESTED,
                              f"{label} is configured but has not been tested.", cfg, settings)
        if cfg.last_test_status != "ok":
            return Resolution(agent_id, mode, ModelState.UNAVAILABLE,
                              f"{label} failed its last connection test; test it again.",
                              cfg, settings)
        return Resolution(agent_id, mode, ModelState.CONNECTED,
                          f"{label} passed its last connection test.", cfg, settings)

    def list(self, project_id: str) -> list[Resolution]:
        return [self.resolve(project_id, a) for a in specialist_agent_ids()]

    # ----------------------------------------------------------------- writes
    def assign(self, *, project_id: str, agent_id: str, mode: AssignmentMode,
               config_id: str | None, updated_by: str) -> Resolution:
        if agent_id not in specialist_agent_ids():
            raise AssignmentError(f"{agent_id!r} cannot use a model in this release")
        if mode is AssignmentMode.EXPLICIT:
            if not config_id or self._config(project_id, config_id) is None:
                # Configurations of other projects are indistinguishable from missing ones.
                raise AssignmentError("model configuration not found in this project")
        else:
            config_id = None
        with self._db.session() as s:
            row = s.scalar(select(AgentModelAssignmentRow).where(
                AgentModelAssignmentRow.project_id == project_id,
                AgentModelAssignmentRow.agent_id == agent_id))
            if row is None:
                row = AgentModelAssignmentRow(id=new_id("ama"), project_id=project_id,
                                              agent_id=agent_id, mode=mode.value,
                                              config_id=config_id, updated_by=updated_by,
                                              updated_at=utcnow())
                s.add(row)
            else:
                row.mode, row.config_id = mode.value, config_id
                row.updated_by, row.updated_at = updated_by, utcnow()
        return self.resolve(project_id, agent_id)
