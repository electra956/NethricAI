"""SQLAlchemy engine and session management."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine.interfaces import DBAPIModule
from sqlalchemy.orm import Session, sessionmaker

from .orm import Base

DEFAULT_SQLITE_URL = "sqlite:///./secassess_dev.db"


@dataclass(frozen=True)
class DatabaseConfig:
    url: str

    @classmethod
    def from_env(cls) -> DatabaseConfig:
        url = os.environ.get("DATABASE_URL") or os.environ.get("SECASSESS_DATABASE_URL")
        if not url:
            url = DEFAULT_SQLITE_URL
        return cls(url=url)

    @property
    def is_sqlite(self) -> bool:
        return self.url.startswith("sqlite")


class Database:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self._session_factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
            class_=Session,
        )

    @contextmanager
    def session(self) -> Iterator[Session]:
        sess = self._session_factory()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()

    def create_all(self) -> None:
        Base.metadata.create_all(self.engine)
        install_append_only_guards(self.engine)

    def ping(self) -> bool:
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    def dispose(self) -> None:
        self.engine.dispose()


def install_append_only_guards(engine: Engine) -> None:
    """Install the audit append-only triggers for the engine's dialect (idempotent)."""
    from .orm import APPEND_ONLY_POSTGRES, APPEND_ONLY_SQLITE

    stmts = {"sqlite": APPEND_ONLY_SQLITE, "postgresql": APPEND_ONLY_POSTGRES}.get(
        engine.dialect.name, ()
    )
    with engine.begin() as conn:
        for stmt in stmts:
            conn.execute(text(stmt))


def create_database(url: str | None = None, *, create_tables: bool = False) -> Database:
    target_url = url or DatabaseConfig.from_env().url
    is_sqlite = target_url.startswith("sqlite")
    connect_args: dict[str, object] = {}
    if is_sqlite:
        connect_args["check_same_thread"] = False
    engine = create_engine(
        target_url,
        future=True,
        pool_pre_ping=not is_sqlite,
        connect_args=connect_args,
    )
    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: DBAPIModule, _connection_record: object) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            if ":memory:" not in target_url and "mode=memory" not in target_url:
                # WAL avoids creating/deleting a rollback journal on every commit (very
                # slow on some Windows volumes); synchronous=FULL keeps each commit,
                # including audit events, durable as before (ADR-046).
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=FULL")
            cursor.close()

    db = Database(engine)
    if create_tables:
        db.create_all()
    return db
