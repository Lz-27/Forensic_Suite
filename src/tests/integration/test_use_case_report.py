"""F2-06: caso de uso de resumen de caso."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from forensic_core.application.use_cases.report import BuildCaseSummaryUseCase, CaseSummary
from forensic_core.domain.common import Severity, SourceType
from forensic_core.domain.event import Event
from forensic_core.domain.finding import Finding
from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.alert_repository import AlertRepository
from forensic_core.storage.repositories.event_repository import EventRepository
from forensic_core.storage.repositories.finding_repository import FindingRepository
from forensic_core.storage.repositories.ioc_repository import IoCRepository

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


def _event(case_id: int, batch_id: int, severity: Severity) -> Event:
    return Event(
        case_id=case_id,
        batch_id=batch_id,
        ts_utc=TS,
        ingested_at=TS,
        source_type=SourceType.SYSLOG,
        parser="syslog",
        severity=severity,
        message="m",
        raw="r",
    )


def test_summary_counts_all_entities(core_database: Database) -> None:
    case_id, batch_id = _seed(core_database)
    with core_database.transaction() as conn:
        EventRepository(conn).add(_event(case_id, batch_id, Severity.HIGH))
        EventRepository(conn).add(_event(case_id, batch_id, Severity.LOW))
        EventRepository(conn).add(_event(case_id, batch_id, Severity.LOW))
        conn.execute(
            "INSERT INTO alerts (case_id, rule_id, severity, title, dedup_key, created_at, updated_at)"
            " VALUES (?, 'r', 'high', 't', 'd', ?, ?)",
            (case_id, TS.isoformat(), TS.isoformat()),
        )
        IoCRepository(conn).add(
            IoC(
                case_id=case_id,
                type=IoCType.IPV4,
                value="10.0.0.5",
                value_norm="10.0.0.5",
                first_seen=TS,
                last_seen=TS,
            )
        )
        FindingRepository(conn).add(
            Finding(
                case_id=case_id,
                category="auth",
                title="Sin MFA",
                severity=Severity.MEDIUM,
                created_at=TS,
            )
        )

    with core_database.transaction() as conn:
        summary = BuildCaseSummaryUseCase(
            EventRepository(conn),
            AlertRepository(conn),
            IoCRepository(conn),
            FindingRepository(conn),
        ).execute(case_id)

    assert summary == CaseSummary(
        case_id=case_id,
        events=3,
        alerts=1,
        iocs=1,
        findings=1,
        events_by_severity={
            "info": 0,
            "low": 2,
            "medium": 0,
            "high": 1,
            "critical": 0,
        },
    )


def test_summary_empty_case(core_database: Database) -> None:
    case_id, _ = _seed(core_database)
    with core_database.transaction() as conn:
        summary = BuildCaseSummaryUseCase(
            EventRepository(conn),
            AlertRepository(conn),
            IoCRepository(conn),
            FindingRepository(conn),
        ).execute(case_id)

    assert summary.events == 0
    assert summary.alerts == 0
    assert summary.iocs == 0
    assert summary.findings == 0
    assert set(summary.events_by_severity.values()) == {0}
