"""F2-06: caso de uso de búsqueda paginada."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.application.use_cases.search import EventQuery, EventsPage, SearchEventsUseCase
from forensic_core.domain.common import Severity, SourceType
from forensic_core.domain.event import Event
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.event_repository import EventRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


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


def _event(case_id: int, batch_id: int, index: int, severity: Severity) -> Event:
    return Event(
        case_id=case_id,
        batch_id=batch_id,
        ts_utc=TS + timedelta(minutes=index),
        ingested_at=TS,
        source_type=SourceType.SYSLOG,
        parser="syslog",
        severity=severity,
        message=f"event {index}",
        raw=f"raw {index}",
    )


def test_search_returns_page_and_total(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        for index in range(5):
            repo.add(_event(case_id, batch_id, index, Severity.LOW))

    with core_database.transaction() as conn:
        page = SearchEventsUseCase(EventRepository(conn)).execute(
            EventQuery(case_id=case_id, limit=2, offset=0)
        )

    assert isinstance(page, EventsPage)
    assert [event.message for event in page.items] == ["event 4", "event 3"]
    assert page.total == 5
    assert page.has_more is True


def test_search_filters_by_severity_and_batch(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        repo.add(_event(case_id, batch_id, 1, Severity.LOW))
        repo.add(_event(case_id, batch_id, 2, Severity.HIGH))
        repo.add(_event(case_id, batch_id, 3, Severity.HIGH))

    with core_database.transaction() as conn:
        page = SearchEventsUseCase(EventRepository(conn)).execute(
            EventQuery(case_id=case_id, batch_id=batch_id, severity=Severity.HIGH)
        )

    assert [event.message for event in page.items] == ["event 3", "event 2"]
    assert page.total == 2
    assert page.has_more is False


def test_search_last_page_has_no_more(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        repo = EventRepository(conn)
        for index in range(3):
            repo.add(_event(case_id, batch_id, index, Severity.LOW))

    with core_database.transaction() as conn:
        page = SearchEventsUseCase(EventRepository(conn)).execute(
            EventQuery(case_id=case_id, limit=2, offset=2)
        )

    assert len(page.items) == 1
    assert page.has_more is False
