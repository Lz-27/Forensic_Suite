"""F2-04: repositorio de eventos sobre una base migrada real."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.common import Severity, SourceType
from forensic_core.domain.event import Event
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.event_repository import EventRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def _seed(database: Database) -> tuple[int, int]:
    with database.transaction() as conn:
        conn.execute("INSERT INTO roles (nombre, permisos) VALUES ('Administrador', '{}')")
        conn.execute(
            "INSERT INTO usuarios (username, password_hash, salt, rol_id, activo)"
            " VALUES ('analyst', 'hash', 'salt', 1, 1)"
        )
        conn.execute(
            "INSERT INTO cases (case_number, title, created_at) VALUES ('C1', 'Caso', ?)",
            (TS.isoformat(),),
        )
        case_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
        conn.execute(
            "INSERT INTO batches (case_id, user_id, source_path, started_at, status, tool_version)"
            " VALUES (?, 1, 'auth.log', ?, 'running', '2.0')",
            (case_id, TS.isoformat()),
        )
        batch_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    return case_id, batch_id


def _event(case_id: int, batch_id: int, *, message: str, severity: Severity, offset: int) -> Event:
    return Event(
        case_id=case_id,
        batch_id=batch_id,
        ts_utc=TS + timedelta(minutes=offset),
        ingested_at=TS,
        source_type=SourceType.SYSLOG,
        parser="syslog",
        severity=severity,
        message=message,
        raw=f"raw:{message}",
        fields={"n": offset},
    )


def test_add_assigns_id_and_get_roundtrips(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    event = _event(case_id, batch_id, message="login ok", severity=Severity.LOW, offset=0)

    with core_database.transaction() as conn:
        stored = EventRepository(conn).add(event)

    assert stored.id is not None
    with core_database.transaction() as conn:
        loaded = EventRepository(conn).get(stored.id)

    assert loaded is not None
    assert loaded.model_dump(exclude={"id"}) == event.model_dump(exclude={"id"})


def test_add_many_and_count(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    events = [
        _event(case_id, batch_id, message=f"m{i}", severity=Severity.LOW, offset=i)
        for i in range(5)
    ]

    with core_database.transaction() as conn:
        inserted = EventRepository(conn).add_many(events)

    assert inserted == 5
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        assert repo.count(case_id=case_id) == 5
        assert repo.count(case_id=case_id, batch_id=batch_id) == 5


def test_list_filters_and_orders(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        repo.add(_event(case_id, batch_id, message="old", severity=Severity.LOW, offset=0))
        repo.add(_event(case_id, batch_id, message="new", severity=Severity.HIGH, offset=10))
        repo.add(_event(case_id, batch_id, message="mid", severity=Severity.HIGH, offset=5))

    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        all_events = repo.list(case_id=case_id)
        high = repo.list(case_id=case_id, severity=Severity.HIGH)

    assert [event.message for event in all_events] == ["new", "mid", "old"]
    assert [event.message for event in high] == ["new", "mid"]


def test_list_paginates(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        for i in range(6):
            repo.add(_event(case_id, batch_id, message=f"m{i}", severity=Severity.LOW, offset=i))

    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        first = repo.list(case_id=case_id, limit=2, offset=0)
        second = repo.list(case_id=case_id, limit=2, offset=2)

    assert [event.message for event in first] == ["m5", "m4"]
    assert [event.message for event in second] == ["m3", "m2"]


def test_delete(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        stored = EventRepository(conn).add(
            _event(case_id, batch_id, message="x", severity=Severity.LOW, offset=0)
        )
        deleted = EventRepository(conn).delete(stored.id or 0)
        assert deleted is True
        assert EventRepository(conn).get(stored.id or 0) is None
        assert EventRepository(conn).delete(stored.id or 0) is False


def test_invalid_pagination_is_rejected(core_database: Database) -> None:
    case_id, _ = _seed(core_database)
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        with pytest.raises(ValueError):
            repo.list(case_id=case_id, limit=0)
        with pytest.raises(ValueError):
            repo.list(case_id=case_id, offset=-1)
