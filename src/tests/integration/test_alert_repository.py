"""F2-04: repositorio de alertas."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.alert import Alert, AlertStatus
from forensic_core.domain.common import Severity
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.alert_repository import AlertRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


def _seed_case(database: Database, number: str = "CASE-001") -> int:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO cases (case_number, title, created_at) VALUES (?, 'Caso', ?)",
            (number, TS.isoformat()),
        )
        return int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])


def _alert(
    case_id: int,
    *,
    dedup: str,
    severity: Severity = Severity.HIGH,
    status: AlertStatus = AlertStatus.NEW,
    offset: int = 0,
) -> Alert:
    return Alert(
        case_id=case_id,
        rule_id="builtin-ssh",
        severity=severity,
        status=status,
        title="Fuerza bruta SSH",
        dedup_key=dedup,
        created_at=TS + timedelta(minutes=offset),
        updated_at=TS + timedelta(minutes=offset),
    )


def test_add_and_get(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        stored = AlertRepository(conn).add(_alert(case_id, dedup="ssh:1"))

    assert stored.id is not None
    with core_database.transaction() as conn:
        loaded = AlertRepository(conn).get(stored.id)

    assert loaded is not None
    assert loaded.model_dump(exclude={"id"}) == stored.model_dump(exclude={"id"})


def test_find_by_dedup_returns_latest(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        repo = AlertRepository(conn)
        first = repo.add(_alert(case_id, dedup="ssh:1", offset=0))
        latest = repo.add(_alert(case_id, dedup="ssh:1", offset=5))

    with core_database.transaction() as conn:
        found = AlertRepository(conn).find_by_dedup(case_id, "ssh:1")
        missing = AlertRepository(conn).find_by_dedup(case_id, "ssh:other")

    assert found is not None
    assert found.id == latest.id != first.id
    assert missing is None


def test_list_filters_status_and_severity(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        repo = AlertRepository(conn)
        repo.add(_alert(case_id, dedup="a", severity=Severity.HIGH, status=AlertStatus.NEW))
        repo.add(_alert(case_id, dedup="b", severity=Severity.LOW, status=AlertStatus.NEW))
        repo.add(_alert(case_id, dedup="c", severity=Severity.HIGH, status=AlertStatus.CLOSED))

    with core_database.transaction() as conn:
        repo = AlertRepository(conn)
        new_high = repo.list(case_id=case_id, status=AlertStatus.NEW, severity=Severity.HIGH)
        total = repo.count(case_id=case_id)

    assert [alert.dedup_key for alert in new_high] == ["a"]
    assert total == 3


def test_update_status(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        stored = AlertRepository(conn).add(_alert(case_id, dedup="x"))
        moment = TS + timedelta(minutes=30)
        assert (
            AlertRepository(conn).update_status(stored.id or 0, AlertStatus.RESOLVED, at=moment)
            is True
        )
        loaded = AlertRepository(conn).get(stored.id or 0)

    assert loaded is not None
    assert loaded.status is AlertStatus.RESOLVED
    assert loaded.updated_at == moment


def test_delete(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        stored = AlertRepository(conn).add(_alert(case_id, dedup="d"))
        repo = AlertRepository(conn)
        assert repo.delete(stored.id or 0) is True
        assert repo.get(stored.id or 0) is None


def test_add_many_and_pagination_guard(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        inserted = AlertRepository(conn).add_many(
            [_alert(case_id, dedup=f"k{i}", offset=i) for i in range(3)]
        )
        repo = AlertRepository(conn)
        with pytest.raises(ValueError):
            repo.list(case_id=case_id, limit=0)

    assert inserted == 3
