"""Observation persistence interface. Every read and write is keyed by project_id."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Protocol

from secassess.contracts.recon import ReconModule, ReconObservation, ScopeStatus


@dataclass(frozen=True)
class StoredObservation:
    """The raw stored form, so verification can detect tampering of either part."""

    record: dict[str, Any]
    digest: str


class ObservationStore(Protocol):
    def put(self, obs: ReconObservation) -> None: ...

    def get(self, project_id: str, obs_id: str) -> ReconObservation | None: ...

    def get_stored(self, project_id: str, obs_id: str) -> StoredObservation | None: ...

    def list(
        self,
        project_id: str,
        *,
        engagement_id: str | None = None,
        module: ReconModule | None = None,
        scope_status: ScopeStatus | None = None,
    ) -> list[ReconObservation]: ...


class InMemoryObservationStore:
    def __init__(self) -> None:
        self._rows: dict[tuple[str, str], StoredObservation] = {}
        self._lock = threading.Lock()

    def put(self, obs: ReconObservation) -> None:
        with self._lock:
            self._rows[(obs.project_id, obs.id)] = StoredObservation(
                obs.model_dump(mode="json"), obs.digest()
            )

    def get_stored(self, project_id: str, obs_id: str) -> StoredObservation | None:
        with self._lock:
            return self._rows.get((project_id, obs_id))

    def get(self, project_id: str, obs_id: str) -> ReconObservation | None:
        stored = self.get_stored(project_id, obs_id)
        return ReconObservation.model_validate(stored.record) if stored else None

    def list(
        self,
        project_id: str,
        *,
        engagement_id: str | None = None,
        module: ReconModule | None = None,
        scope_status: ScopeStatus | None = None,
    ) -> list[ReconObservation]:
        with self._lock:
            rows = [v for (p, _), v in self._rows.items() if p == project_id]
        out = [ReconObservation.model_validate(r.record) for r in rows]
        return sorted(
            (
                o
                for o in out
                if (engagement_id is None or o.engagement_id == engagement_id)
                and (module is None or o.module is module)
                and (scope_status is None or o.scope_status is scope_status)
            ),
            key=lambda o: (o.module.value, o.kind, o.subject),
        )

    def _tamper_for_tests(self, project_id: str, obs_id: str, record: dict[str, Any]) -> None:
        with self._lock:
            old = self._rows[(project_id, obs_id)]
            self._rows[(project_id, obs_id)] = StoredObservation(record, old.digest)
