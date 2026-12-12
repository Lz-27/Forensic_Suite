"""Repositorio de hallazgos de auditoría (F2-04)."""

from __future__ import annotations

from collections.abc import Iterable

from forensic_core.domain.common import Severity
from forensic_core.domain.finding import Finding, FindingStatus
from forensic_core.storage.repositories.base import RepositoryBase
from forensic_core.storage.repositories.mappers import (
    FINDING_INSERT_COLUMNS,
    finding_to_params,
    row_to_finding,
)

__all__ = ["FindingRepository"]

_INSERT_SQL = (
    f"INSERT INTO findings ({', '.join(FINDING_INSERT_COLUMNS)}) "  # nosec B608
    f"VALUES ({', '.join('?' for _ in FINDING_INSERT_COLUMNS)})"
)
_SELECT_SQL = "SELECT * FROM findings WHERE id = ?"
_LIST_SQL = """
    SELECT * FROM findings
    WHERE case_id = :case_id
      AND (:status IS NULL OR status = :status)
      AND (:severity IS NULL OR severity = :severity)
    ORDER BY created_at DESC, id DESC
    LIMIT :limit OFFSET :offset
"""
_DELETE_SQL = "DELETE FROM findings WHERE id = ?"
_COUNT_SQL = """
    SELECT COUNT(*) FROM findings
    WHERE case_id = :case_id
      AND (:status IS NULL OR status = :status)
      AND (:severity IS NULL OR severity = :severity)
"""


class FindingRepository(RepositoryBase):
    """Acceso parametrizado a la tabla ``findings``."""

    def add(self, finding: Finding) -> Finding:
        finding.id = self._insert(_INSERT_SQL, finding_to_params(finding))
        return finding

    def add_many(self, findings: Iterable[Finding]) -> int:
        rows = [finding_to_params(finding) for finding in findings]
        if not rows:
            return 0
        self._conn.executemany(_INSERT_SQL, rows)
        return len(rows)

    def get(self, entity_id: int) -> Finding | None:
        row = self._fetchone(_SELECT_SQL, (entity_id,))
        return row_to_finding(row) if row is not None else None

    def list(
        self,
        *,
        case_id: int,
        status: FindingStatus | str | None = None,
        severity: Severity | str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[Finding]:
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
        return [row_to_finding(row) for row in rows]

    def count(
        self,
        *,
        case_id: int,
        status: FindingStatus | str | None = None,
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
