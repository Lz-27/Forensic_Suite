"""Conexiones SQLite con PRAGMAs forenses y transacciones explícitas.

Regla del proyecto: **una conexión por hilo/proceso**; nunca se comparte una
conexión entre hilos. WAL + ``busy_timeout`` reducen los bloqueos en la UI y
en pipelines de ingesta concurrentes.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

JournalMode = Literal["WAL", "DELETE", "TRUNCATE", "PERSIST", "MEMORY", "OFF"]
SynchronousMode = Literal["OFF", "NORMAL", "FULL", "EXTRA"]


class Database:
    """Fábrica de conexiones a una base SQLite concreta."""

    def __init__(
        self,
        path: str | Path,
        *,
        journal_mode: JournalMode = "WAL",
        synchronous: SynchronousMode = "NORMAL",
        busy_timeout_ms: int = 5000,
        cache_size_kb: int = 64_000,
    ) -> None:
        self.path = Path(path)
        self.journal_mode = journal_mode
        self.synchronous = synchronous
        self.busy_timeout_ms = busy_timeout_ms
        self.cache_size_kb = cache_size_kb

    @contextmanager
    def connect(self, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        """Context manager de conexión configurada (no hace commit implícito)."""

        self.path.parent.mkdir(parents=True, exist_ok=True)
        if readonly and not self.path.exists():
            raise FileNotFoundError(f"Base de datos no encontrada: {self.path}")

        uri = f"{self.path.resolve().as_uri()}?mode=ro" if readonly else str(self.path)
        conn = sqlite3.connect(uri, uri=readonly, timeout=self.busy_timeout_ms / 1000)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            conn.execute("PRAGMA foreign_keys=ON")
            if not readonly:
                conn.execute(f"PRAGMA journal_mode={self.journal_mode}")
                conn.execute(f"PRAGMA synchronous={self.synchronous}")
                conn.execute("PRAGMA temp_store=MEMORY")
                conn.execute(f"PRAGMA cache_size=-{int(self.cache_size_kb)}")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Transacción con commit al salir y rollback ante cualquier error."""

        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def integrity_check(self) -> bool:
        """Ejecuta ``PRAGMA integrity_check`` y devuelve ``True`` si es ``ok``."""

        if not self.path.exists():
            return True
        with self.connect(readonly=True) as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
        return bool(row and str(row[0]).lower() == "ok")
