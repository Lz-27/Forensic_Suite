"""F2-06: caso de uso de enriquecimiento de IoCs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.application.use_cases.enrich import EnrichIoCsUseCase, EnrichmentResult
from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.ioc_repository import IoCRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


def _seed_case(database: Database) -> int:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO cases (case_number, title, created_at) VALUES ('C1', 'Caso', ?)",
            (TS.isoformat(),),
        )
        return int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])


def _ioc(
    case_id: int,
    *,
    value: str = "10.0.0.5",
    first: datetime = TS,
    last: datetime = TS,
    risk: int = 0,
    confidence: float = 0.0,
    sources: list[str] | None = None,
    classification: str | None = None,
) -> IoC:
    return IoC(
        case_id=case_id,
        type=IoCType.IPV4,
        value=value,
        value_norm=value,
        first_seen=first,
        last_seen=last,
        risk_score=risk,
        confidence=confidence,
        sources=sources or [],
        classification=classification,
    )


def test_empty_input_returns_zeros(core_database: Database) -> None:
    with core_database.transaction() as conn:
        result = EnrichIoCsUseCase(IoCRepository(conn)).execute([])

    assert result == EnrichmentResult()


def test_new_iocs_are_created(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        result = EnrichIoCsUseCase(IoCRepository(conn)).execute(
            [_ioc(case_id, value="10.0.0.5"), _ioc(case_id, value="10.0.0.6")]
        )

    assert result == EnrichmentResult(processed=2, created=2, updated=0)
    with core_database.transaction() as conn:
        assert IoCRepository(conn).count(case_id=case_id) == 2


def test_existing_ioc_is_merged(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    later = TS + timedelta(minutes=30)
    with core_database.transaction() as conn:
        repo = IoCRepository(conn)
        first = repo.upsert(_ioc(case_id, sources=["cti"], risk=10, confidence=0.4))
        first_id = first.id

    with core_database.transaction() as conn:
        result = EnrichIoCsUseCase(IoCRepository(conn)).execute(
            [
                _ioc(
                    case_id,
                    first=TS - timedelta(minutes=5),
                    last=later,
                    risk=90,
                    confidence=0.9,
                    sources=["cti", "manual"],
                    classification="scanner",
                )
            ]
        )

    assert result == EnrichmentResult(processed=1, created=0, updated=1)
    with core_database.transaction() as conn:
        stored = IoCRepository(conn).get_by_value(case_id, IoCType.IPV4, "10.0.0.5")
        assert IoCRepository(conn).count(case_id=case_id) == 1

    assert stored is not None
    assert stored.id == first_id
    assert stored.count == 2
    assert stored.first_seen == TS - timedelta(minutes=5)
    assert stored.last_seen == later
    assert stored.risk_score == 90
    assert stored.confidence == 0.9
    assert stored.sources == ["cti", "manual"]
    assert stored.classification == "scanner"
