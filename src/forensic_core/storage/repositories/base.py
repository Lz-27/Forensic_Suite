"""Base mínima para repositorios SQLite (F2-04).

Los repositorios reciben una conexión ya abierta (por ejemplo la de
``UnitOfWork``) y no gestionan transacciones: el caso de uso decide cuándo
confirmar. Toda consulta usa parámetros vinculados; no se interpola entrada del
usuario en el SQL.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any, TypeAlias

__all__ = ["Params", "RepositoryBase"]

Params: TypeAlias = Sequence[Any] | Mapping[str, Any]


class RepositoryBase:
    """Utilidades de lectura/escritura compartidas por los repositorios."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._conn = connection

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    def _fetchone(self, sql: str, params: Params = ()) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._conn.execute(sql, params).fetchone()
        return row

    def _fetchall(self, sql: str, params: Params = ()) -> list[sqlite3.Row]:
        rows: list[sqlite3.Row] = self._conn.execute(sql, params).fetchall()
        return rows

    def _insert(self, sql: str, params: Params) -> int:
        cursor = self._conn.execute(sql, params)
        return int(cursor.lastrowid or 0)

    def _delete(self, sql: str, entity_id: int) -> bool:
        cursor = self._conn.execute(sql, (entity_id,))
        return cursor.rowcount > 0
