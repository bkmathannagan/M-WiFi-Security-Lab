"""SQLite engine and session lifecycle management."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Union

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from models.base import Base
from utils.logging_config import get_logger

logger = get_logger("database.engine")


class DatabaseManager:
    """Manages SQLite engine creation, PRAGMA enforcement, and ORM sessions."""

    def __init__(self, db_path: Union[str, Path] = "data/mwifi_security_lab.db") -> None:
        self._db_path_str = str(db_path)
        self._is_memory = self._db_path_str == ":memory:"

        if not self._is_memory:
            path_obj = Path(self._db_path_str)
            path_obj.parent.mkdir(parents=True, exist_ok=True)
            url = f"sqlite:///{path_obj.as_posix()}"
            self.engine: Engine = create_engine(
                url,
                future=True,
                connect_args={"check_same_thread": False},
            )
        else:
            self.engine = create_engine(
                "sqlite:///:memory:",
                future=True,
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )

        self._register_sqlite_pragmas()
        self._session_factory = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

    def _register_sqlite_pragmas(self) -> None:
        """Enforce foreign keys and WAL journal mode on every SQLite connection."""
        is_memory = self._is_memory

        @event.listens_for(self.engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

    def create_all_tables(self) -> None:
        """Create all ORM tables if they do not exist."""
        Base.metadata.create_all(self.engine)

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Provide a transactional scope around a series of operations."""
        session: Session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_session(self) -> Session:
        """Return a new SQLAlchemy session (caller manages lifecycle)."""
        return self._session_factory()

    def dispose(self) -> None:
        """Close all pooled connections."""
        self.engine.dispose()
