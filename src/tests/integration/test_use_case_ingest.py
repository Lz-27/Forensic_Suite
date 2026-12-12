"""F2-06: caso de uso de ingesta."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from forensic_core.application.use_cases.ingest import IngestEventsUseCase, IngestStats
from forensic_core.ingestion.normalizer import EventNormalizer
from forensic_core.ports.parsing import ParseContext, RawEvent
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.event_repository import EventRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


class _FixedClock:
    def now(self) -> datetime:
        return TS

    def utc_now(self) -> datetime:
        return TS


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


def _ctx(case_id: int, batch_id: int) -> ParseContext:
    return ParseContext(case_id=case_id, batch_id=batch_id, source_type="syslog")


def _raw(index: int, **overrides: Any) -> RawEvent:
    data: dict[str, Any] = {
        "parser": "syslog",
        "message": f"event {index}",
        "raw": f"raw {index}",
        "source_type": "syslog",
        "severity": "low",
    }
    data.update(overrides)
    return RawEvent(**data)


def test_ingest_persists_normalized_events(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    ctx = _ctx(case_id, batch_id)

    with core_database.transaction() as conn:
        use_case = IngestEventsUseCase(EventNormalizer(clock=_FixedClock()), EventRepository(conn))
        stats = use_case.execute([_raw(i) for i in range(3)], ctx)

    assert stats == IngestStats(received=3, stored=3, rejected=0)
    with core_database.transaction() as conn:
        assert EventRepository(conn).count(case_id=case_id, batch_id=batch_id) == 3


def test_ingest_counts_rejected_events(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    ctx = _ctx(case_id, batch_id)

    with core_database.transaction() as conn:
        use_case = IngestEventsUseCase(EventNormalizer(clock=_FixedClock()), EventRepository(conn))
        stats = use_case.execute([_raw(1), _raw(2, parser=""), _raw(3)], ctx)

    assert stats.received == 3
    assert stats.stored == 2
    assert stats.rejected == 1
    assert len(stats.errors) == 1


def test_ingest_is_idempotent_per_batch(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    ctx = _ctx(case_id, batch_id)
    raws = [_raw(i) for i in range(2)]

    with core_database.transaction() as conn:
        use_case = IngestEventsUseCase(EventNormalizer(clock=_FixedClock()), EventRepository(conn))
        first = use_case.execute(raws, ctx)

    with core_database.transaction() as conn:
        use_case = IngestEventsUseCase(EventNormalizer(clock=_FixedClock()), EventRepository(conn))
        second = use_case.execute(raws, ctx)

    assert first.stored == 2
    assert second.skipped is True
    assert second.stored == 0
    with core_database.transaction() as conn:
        assert EventRepository(conn).count(case_id=case_id) == 2


def test_ingest_can_force_reinsertion(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    ctx = _ctx(case_id, batch_id)
    raws = [_raw(i) for i in range(2)]

    with core_database.transaction() as conn:
        use_case = IngestEventsUseCase(EventNormalizer(clock=_FixedClock()), EventRepository(conn))
        use_case.execute(raws, ctx)
        forced = use_case.execute(raws, ctx, skip_if_batch_populated=False)

    assert forced.stored == 2
    with core_database.transaction() as conn:
        assert EventRepository(conn).count(case_id=case_id) == 4
