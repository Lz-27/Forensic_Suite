"""F2-04: los repositorios cumplen el puerto ``Repository``."""

from __future__ import annotations

import sqlite3

import pytest
from forensic_core.ports.repository import Repository
from forensic_core.storage.repositories import (
    AlertRepository,
    CaseRepository,
    EventRepository,
    FindingRepository,
    IoCRepository,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "repository_type",
    [AlertRepository, CaseRepository, EventRepository, FindingRepository, IoCRepository],
)
def test_repository_implements_port(repository_type: type) -> None:
    connection = sqlite3.connect(":memory:")
    try:
        assert isinstance(repository_type(connection), Repository)
    finally:
        connection.close()
