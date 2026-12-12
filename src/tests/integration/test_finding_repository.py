"""F2-04: repositorio de hallazgos."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.common import Severity
from forensic_core.domain.finding import Finding, FindingStatus
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.finding_repository import FindingRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


def _seed_case(database: Database, number: str = "CASE-001") -> int:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO cases (case_number, title, created_at) VALUES (?, 'Caso', ?)",
            (number, TS.isoformat()),
        )
        return int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])


def _finding(
    case_id: int,
    *,
    title: str,
    status: FindingStatus = FindingStatus.OPEN,
    severity: Severity = Severity.MEDIUM,
    offset: int = 0,
) -> Finding:
    return Finding(
        case_id=case_id,
        category="authentication",
        title=title,
        severity=severity,
        status=status,
        created_at=TS + timedelta(minutes=offset),
    )


def test_add_and_get(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        stored = FindingRepository(conn).add(_finding(case_id, title="Sin MFA"))

    assert stored.id is not None
    with core_database.transaction() as conn:
        loaded = FindingRepository(conn).get(stored.id)

    assert loaded is not None
    assert loaded.model_dump(exclude={"id"}) == stored.model_dump(exclude={"id"})


def test_list_filters_and_orders(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        repo = FindingRepository(conn)
        repo.add(_finding(case_id, title="old", status=FindingStatus.OPEN, offset=0))
        repo.add(_finding(case_id, title="new", status=FindingStatus.REMEDIATED, offset=5))
        repo.add(_finding(case_id, title="mid", status=FindingStatus.OPEN, offset=1))

    with core_database.transaction() as conn:
        repo = FindingRepository(conn)
        all_findings = repo.list(case_id=case_id)
        open_findings = repo.list(case_id=case_id, status=FindingStatus.OPEN)
        open_count = repo.count(case_id=case_id, status=FindingStatus.OPEN)

    assert [finding.title for finding in all_findings] == ["new", "mid", "old"]
    assert [finding.title for finding in open_findings] == ["mid", "old"]
    assert open_count == 2


def test_add_many_and_delete(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        inserted = FindingRepository(conn).add_many(
            [_finding(case_id, title=f"f{i}", offset=i) for i in range(3)]
        )

    assert inserted == 3
    with core_database.transaction() as conn:
        repo = FindingRepository(conn)
        target = repo.list(case_id=case_id)[0]
        assert repo.delete(target.id or 0) is True
        assert repo.count(case_id=case_id) == 2


def test_invalid_pagination_is_rejected(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        repo = FindingRepository(conn)
        with pytest.raises(ValueError):
            repo.list(case_id=case_id, limit=0)
        with pytest.raises(ValueError):
            repo.list(case_id=case_id, offset=-1)
