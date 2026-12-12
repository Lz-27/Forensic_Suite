"""Repositorio de alertas y deduplicación (F2-04)."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from forensic_core.domain.alert import Alert, AlertStatus
from forensic_core.domain.common import Severity
from forensic_core.storage.repositories.base import RepositoryBase
from forensic_core.storage.repositories.mappers import (
    ALERT_INSERT_COLUMNS,
    alert_to_params,
    row_to_alert,
)

__all__ = ["AlertRepository"]

_INSERT_SQL = (
    f"INSERT INTO alerts ({', '.join(ALERT_INSERT_COLUMNS)}) "  # nosec B608
    f"VALUES ({', '.join('?' for _ in ALERT_INSERT_COLUMNS)})"
)
_SELECT_SQL = "SELECT * FROM alerts WHERE id = ?"
_SELECT_BY_DEDUP_SQL = """
    SELECT * FROM alerts
    WHERE case_id = ? AND dedup_key = ?
    ORDER BY id DESC
    LIMIT 1
"""
_LIST_SQL = """
    SELECT * FROM alerts
    WHERE case_id = :case_id
      AND (:status IS NULL OR status = :status)
      AND (:severity IS NULL OR severity = :severity)
    ORDER BY created_at DESC, id DESC
    LIMIT :limit OFFSET :offset
"""
_UPDATE_STATUS_SQL = """
    UPDATE alerts SET status = ?, updated_at = ?
    WHERE id = ?
"""
_DELETE_SQL = "DELETE FROM alerts WHERE id = ?"
_COUNT_SQL = """
    SELECT COUNT(*) FROM alerts
    WHERE case_id = :case_id
      AND (:status IS NULL OR status = :status)
      AND (:severity IS NULL OR severity = :severity)
"""


class AlertRepository(RepositoryBase):
    """Acceso parametrizado a la tabla ``alerts``."""

    def add(self, alert: Alert) -> Alert:
        alert.id = self._insert(_INSERT_SQL, alert_to_params(alert))
        return alert

    def add_many(self, alerts: Iterable[Alert]) -> int:
        rows = [alert_to_params(alert) for alert in alerts]
        if not rows:
            return 0
        self._conn.executemany(_INSERT_SQL, rows)
        return len(rows)

    def get(self, entity_id: int) -> Alert | None:
        row = self._fetchone(_SELECT_SQL, (entity_id,))
        return row_to_alert(row) if row is not None else None

    def find_by_dedup(self, case_id: int, dedup_key: str) -> Alert | None:
        row = self._fetchone(_SELECT_BY_DEDUP_SQL, (case_id, dedup_key))
        return row_to_alert(row) if row is not None else None

    def list(
        self,
        *,
        case_id: int,
        status: AlertStatus | str | None = None,
        severity: Severity | str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[Alert]:
        if limit < 1:
            raise ValueError("limit debe ser >= 1.")
        if offset < 0:
            raise ValueError("offset debe ser >= 0.")
        rows = self._fetchall(
            _LIST_SQL,
            {
                "case_id": case_id,
                "status": str(status) if status is not None else None,
                "severity": str(severity) if severity is not None else None,
                "limit": limit,
                "offset": offset,
            },
        )
        return [row_to_alert(row) for row in rows]

    def update_status(self, entity_id: int, status: AlertStatus, *, at: datetime) -> bool:
        cursor = self._conn.execute(_UPDATE_STATUS_SQL, (str(status), at.isoformat(), entity_id))
        return cursor.rowcount > 0

    def count(
        self,
        *,
        case_id: int,
        status: AlertStatus | str | None = None,
        severity: Severity | str | None = None,
    ) -> int:
        row = self._fetchone(
            _COUNT_SQL,
            {
                "case_id": case_id,
                "status": str(status) if status is not None else None,
                "severity": str(severity) if severity is not None else None,
            },
        )
        return int(row[0]) if row is not None else 0

    def delete(self, entity_id: int) -> bool:
        return self._delete(_DELETE_SQL, entity_id)
