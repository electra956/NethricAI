"""Load and lock the versioned security test-case catalog.

``baseline.lock.json`` pins each case's content digest to its version. A content change
without a version bump fails ``check_lock`` (and the catalog tests), so a coverage
result recorded against ``TC-X@1.0.0`` always refers to the same wording.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import yaml

from secassess.contracts.mapping import TestCase, TestCaseCatalog

CATALOG_DIR = Path(__file__).parent / "catalog"
BASELINE = CATALOG_DIR / "baseline.yaml"
LOCK = CATALOG_DIR / "baseline.lock.json"


class CatalogError(ValueError):
    pass


def load_catalog(path: Path = BASELINE) -> TestCaseCatalog:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    catalog = TestCaseCatalog.model_validate(data)
    ids = [t.id for t in catalog.test_cases]
    if len(ids) != len(set(ids)):
        raise CatalogError("duplicate test-case ids")
    return catalog


@lru_cache(maxsize=1)
def baseline_catalog() -> TestCaseCatalog:
    return load_catalog()


def lock_entries(catalog: TestCaseCatalog) -> dict[str, dict[str, str]]:
    return {t.id: {"version": t.version, "digest": t.digest()} for t in catalog.test_cases}


def check_lock(catalog: TestCaseCatalog, lock_path: Path = LOCK) -> list[str]:
    """Problems where content changed but the version did not."""
    locked = json.loads(lock_path.read_text(encoding="utf-8"))["test_cases"]
    problems: list[str] = []
    for tid, cur in lock_entries(catalog).items():
        old = locked.get(tid)
        if old and old["version"] == cur["version"] and old["digest"] != cur["digest"]:
            problems.append(f"{tid}: content changed without a version bump")
    return problems


def write_lock(catalog: TestCaseCatalog, lock_path: Path = LOCK) -> None:
    lock_path.write_text(
        json.dumps(
            {"catalog_id": catalog.catalog_id, "version": catalog.version,
             "test_cases": lock_entries(catalog)},
            indent=2, sort_keys=True,
        ) + "\n",
        encoding="utf-8",
    )


def get_case(catalog: TestCaseCatalog, test_case_id: str) -> TestCase | None:
    return next((t for t in catalog.test_cases if t.id == test_case_id), None)
