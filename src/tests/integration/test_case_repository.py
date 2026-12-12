"""F2-04: repositorio de casos."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.case import Case, CaseStatus, Priority
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.case_repository import CaseRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


def _case(number: str, *, status: CaseStatus = CaseStatus.NEW, offset: int = 0) -> Case:
    return Case(
        case_number=number,
        title=f"Caso {number}",
        status=status,
        priority=Priority.MEDIUM,
        created_at=TS + timedelta(hours=offset),
    )


def test_add_get_and_get_by_number(core_database: Database) -> None:
    with core_database.transaction() as conn:
        stored = CaseRepository(conn).add(_case("CASE-001"))

    assert stored.id is not None
    with core_database.transaction() as conn:
        repo = CaseRepository(conn)
        by_id = repo.get(stored.id)
        by_number = repo.get_by_number("CASE-001")

    assert by_id is not None and by_id.case_number == "CASE-001"
    assert by_number is not None and by_number.id == stored.id


def test_case_number_is_unique(core_database: Database) -> None:
    with core_database.transaction() as conn:
        CaseRepository(conn).add(_case("CASE-DUP"))

    with pytest.raises(sqlite3.IntegrityError), core_database.transaction() as conn:
        CaseRepository(conn).add(_case("CASE-DUP"))


def test_list_filters_by_status_and_orders(core_database: Database) -> None:
    with core_database.transaction() as conn:
        repo = CaseRepository(conn)
        repo.add(_case("C1", status=CaseStatus.NEW, offset=0))
        repo.add(_case("C2", status=CaseStatus.CLOSED, offset=1))
        repo.add(_case("C3", status=CaseStatus.OPEN, offset=2))

    with core_database.transaction() as conn:
        repo = CaseRepository(conn)
        all_cases = repo.list()
        open_cases = repo.list(status=CaseStatus.OPEN)
        total = repo.count()

    assert [case.case_number for case in all_cases] == ["C3", "C2", "C1"]
    assert [case.case_number for case in open_cases] == ["C3"]
    assert total == 3


def test_add_many_and_delete(core_database: Database) -> None:
    with core_database.transaction() as conn:
        inserted = CaseRepository(conn).add_many([_case("B1"), _case("B2")])

    assert inserted == 2
    with core_database.transaction() as conn:
        repo = CaseRepository(conn)
        target = repo.get_by_number("B1")
        assert target is not None and target.id is not None
        assert repo.delete(target.id) is True
        assert repo.get(target.id) is None
        assert repo.delete(target.id) is False


def test_invalid_pagination_is_rejected(core_database: Database) -> None:
    with core_database.transaction() as conn:
        repo = CaseRepository(conn)
        with pytest.raises(ValueError):
            repo.list(limit=0)
        with pytest.raises(ValueError):
            repo.list(offset=-1)
