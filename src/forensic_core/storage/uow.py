"""Unidad de trabajo transaccional y escritura por lotes (F1-09).

Una conexión SQLite por hilo/proceso. ``executemany_batched`` confirma cada
bloque para liberar el lock de escritura; si el bloque falla, la transacción
activa se revierte. Para ingestas idempotentes, el llamador debe usar claves
únicas (hash/evidencia) y reintentar solo los bloques fallidos.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from types import TracebackType
from typing import Any, Self

from forensic_core.storage.connection import Database

__all__ = ["UnitOfWork", "iter_batches"]


class UnitOfWork:
    """Context manager que encapsula conexión, transacción y lotes."""

    def __init__(
        self,
        database: Database,
        *,
        batch_size: int = 2000,
        immediate: bool = False,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size debe ser >= 1.")
        self.database = database
        self.batch_size = batch_size
        self.immediate = immediate
        self._context: Any = None
        self.connection: sqlite3.Connection | None = None

    def __enter__(self) -> Self:
        if self.connection is not None:
            raise RuntimeError("UnitOfWork ya está abierto.")
        self._context = self.database.transaction(immediate=self.immediate)
        self.connection = self._context.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._context is None:
            return
        try:
            self._context.__exit__(exc_type, exc, traceback)
        finally:
            self.connection = None
            self._context = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self.connection is None:
            raise RuntimeError("UnitOfWork no está abierto.")
        return self.connection

    def execute(self, sql: str, parameters: Sequence[Any] = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, parameters)

    def executemany(
        self,
        sql: str,
        rows: Iterable[Sequence[Any]],
        *,
        batch_size: int | None = None,
    ) -> int:
        """Ejecuta ``executemany`` por bloques y confirma cada bloque."""

        size = batch_size or self.batch_size
        if size < 1:
            raise ValueError("batch_size debe ser >= 1.")
        total = 0
        for batch in iter_batches(rows, size):
            self.conn.executemany(sql, batch)
            self.conn.commit()
            total += len(batch)
        return total

    def fetchall(self, sql: str, parameters: Sequence[Any] = ()) -> list[sqlite3.Row]:
        rows: list[sqlite3.Row] = self.conn.execute(sql, parameters).fetchall()
        return rows

    def fetchone(self, sql: str, parameters: Sequence[Any] = ()) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self.conn.execute(sql, parameters).fetchone()
        return row


def iter_batches(rows: Iterable[Sequence[Any]], size: int) -> Iterator[list[Sequence[Any]]]:
    """Agrupa cualquier iterable en listas de tamaño ``size``."""

    if size < 1:
        raise ValueError("size debe ser >= 1.")
    batch: list[Sequence[Any]] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch
