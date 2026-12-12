"""Repositorio de eventos normalizados (F2-04)."""

from __future__ import annotations

from collections.abc import Iterable

from forensic_core.domain.common import Severity
from forensic_core.domain.event import Event
from forensic_core.storage.repositories.base import RepositoryBase
from forensic_core.storage.repositories.mappers import (
    EVENT_INSERT_COLUMNS,
    event_to_params,
    row_to_event,
)

__all__ = ["EventRepository"]

_INSERT_SQL = (
    f"INSERT INTO events ({', '.join(EVENT_INSERT_COLUMNS)}) "  # nosec B608
    f"VALUES ({', '.join('?' for _ in EVENT_INSERT_COLUMNS)})"
)
_SELECT_SQL = "SELECT * FROM events WHERE id = ?"
_LIST_SQL = """
    SELECT * FROM events
    WHERE case_id = :case_id
      AND (:batch_id IS NULL OR batch_id = :batch_id)
      AND (:severity IS NULL OR severity = :severity)
    ORDER BY COALESCE(ts_utc, ingested_at) DESC, id DESC
    LIMIT :limit OFFSET :offset
"""
_DELETE_SQL = "DELETE FROM events WHERE id = ?"
_COUNT_SQL = """
    SELECT COUNT(*) FROM events
    WHERE case_id = :case_id
      AND (:batch_id IS NULL OR batch_id = :batch_id)
      AND (:severity IS NULL OR severity = :severity)
"""


class EventRepository(RepositoryBase):
    """Acceso parametrizado a la tabla ``events``."""

    def add(self, event: Event) -> Event:
        event.id = self._insert(_INSERT_SQL, event_to_params(event))
        return event

    def add_many(self, events: Iterable[Event]) -> int:
        rows = [event_to_params(event) for event in events]
        if not rows:
            return 0
        self._conn.executemany(_INSERT_SQL, rows)
        return len(rows)

    def get(self, entity_id: int) -> Event | None:
        row = self._fetchone(_SELECT_SQL, (entity_id,))
        return row_to_event(row) if row is not None else None

    def list(
        self,
        *,
        case_id: int,
        batch_id: int | None = None,
        severity: Severity | str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[Event]:
        if limit < 1:
            raise ValueError("limit debe ser >= 1.")
        if offset < 0:
            raise ValueError("offset debe ser >= 0.")
        rows = self._fetchall(
            _LIST_SQL,
            {
                "case_id": case_id,
                "batch_id": batch_id,
                "severity": str(severity) if severity is not None else None,
                "limit": limit,
                "offset": offset,
            },
        )
        return [row_to_event(row) for row in rows]

    def count(
        self,
        *,
        case_id: int,
        batch_id: int | None = None,
        severity: Severity | str | None = None,
    ) -> int:
        row = self._fetchone(
            _COUNT_SQL,
            {
                "case_id": case_id,
                "batch_id": batch_id,
                "severity": str(severity) if severity is not None else None,
            },
        )
        return int(row[0]) if row is not None else 0

    def delete(self, entity_id: int) -> bool:
        return self._delete(_DELETE_SQL, entity_id)
