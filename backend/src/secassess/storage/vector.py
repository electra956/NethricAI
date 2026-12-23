"""Portable embedding column: pgvector ``vector`` on PostgreSQL, JSON elsewhere (SQLite).

No extra dependency: pgvector accepts the text form ``[1,2,3]`` for input and returns the
same form, so a small TypeDecorator is enough. Dimensions are not fixed in the column so
several embedding models can coexist; an ANN index (HNSW) needs a fixed dimension and is
created per model in deployment (see ADR-026).
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import JSON
from sqlalchemy.engine import Dialect
from sqlalchemy.types import TypeDecorator, TypeEngine, UserDefinedType


class _PgVector(UserDefinedType[list[float]]):
    cache_ok = True

    def get_col_spec(self, **_kw: Any) -> str:
        return "vector"


class EmbeddingVector(TypeDecorator[list[float]]):
    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(_PgVector())
        return dialect.type_descriptor(JSON())

    def process_bind_param(self, value: list[float] | None, dialect: Dialect) -> Any:
        if value is None:
            return None
        if dialect.name == "postgresql":
            return "[" + ",".join(f"{float(v):.7g}" for v in value) + "]"
        return [float(v) for v in value]

    def process_result_value(self, value: Any, dialect: Dialect) -> list[float] | None:
        if value is None:
            return None
        if isinstance(value, str):
            return [float(v) for v in json.loads(value)]
        return [float(v) for v in value]
