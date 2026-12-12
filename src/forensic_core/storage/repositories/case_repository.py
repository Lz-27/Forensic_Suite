"""Repositorio de casos de investigación (F2-04)."""

from __future__ import annotations

from collections.abc import Iterable

from forensic_core.domain.case import Case, CaseStatus
from forensic_core.storage.repositories.base import RepositoryBase
from forensic_core.storage.repositories.mappers import (
    CASE_INSERT_COLUMNS,
    case_to_params,
    row_to_case,
)

__all__ = ["CaseRepository"]

_INSERT_SQL = (
    f"INSERT INTO cases ({', '.join(CASE_INSERT_COLUMNS)}) "  # nosec B608
    f"VALUES ({', '.join('?' for _ in CASE_INSERT_COLUMNS)})"
)
_SELECT_SQL = "SELECT * FROM cases WHERE id = ?"
_SELECT_BY_NUMBER_SQL = "SELECT * FROM cases WHERE case_number = ?"
_LIST_SQL = """
    SELECT * FROM cases
    WHERE (:status IS NULL OR status = :status)
    ORDER BY created_at DESC, id DESC
    LIMIT :limit OFFSET :offset
"""
_DELETE_SQL = "DELETE FROM cases WHERE id = ?"
_COUNT_SQL = "SELECT COUNT(*) FROM cases WHERE (:status IS NULL OR status = :status)"


class CaseRepository(RepositoryBase):
    """Acceso parametrizado a la tabla ``cases``."""

    def add(self, case: Case) -> Case:
        case.id = self._insert(_INSERT_SQL, case_to_params(case))
        return case

    def add_many(self, cases: Iterable[Case]) -> int:
        rows = [case_to_params(case) for case in cases]
        if not rows:
            return 0
        self._conn.executemany(_INSERT_SQL, rows)
        return len(rows)

    def get(self, entity_id: int) -> Case | None:
        row = self._fetchone(_SELECT_SQL, (entity_id,))
        return row_to_case(row) if row is not None else None

    def get_by_number(self, case_number: str) -> Case | None:
        row = self._fetchone(_SELECT_BY_NUMBER_SQL, (case_number,))
        return row_to_case(row) if row is not None else None

    def list(
        self,
        *,
        status: CaseStatus | str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[Case]:
        if limit < 1:
            raise ValueError("limit debe ser >= 1.")
        if offset < 0:
            raise ValueError("offset debe ser >= 0.")
        rows = self._fetchall(
            _LIST_SQL,
            {
                "status": str(status) if status is not None else None,
                "limit": limit,
                "offset": offset,
            },
        )
        return [row_to_case(row) for row in rows]

    def count(self, *, status: CaseStatus | str | None = None) -> int:
        row = self._fetchone(
            _COUNT_SQL,
            {"status": str(status) if status is not None else None},
        )
        return int(row[0]) if row is not None else 0

    def delete(self, entity_id: int) -> bool:
        return self._delete(_DELETE_SQL, entity_id)
