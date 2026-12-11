"""F1-11: benchmarks de paginación y propiedades de ventanas de página."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator

import pytest
from app.models.table_models import (
    Column,
    PagedTableModel,
    SequencePageSource,
    SqlitePageSource,
)
from hypothesis import given, settings
from hypothesis import strategies as st

_benchmark = pytest.importorskip("pytest_benchmark")
BenchmarkFixture = _benchmark.fixture.BenchmarkFixture

pytestmark = pytest.mark.perf

ROWS = 100_000


@pytest.fixture(scope="module")
def qt_app():
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication(["forensic-suite-perf"])
    return app


def _columns() -> tuple[Column, ...]:
    return (
        Column("id", "ID"),
        Column("usuario", "Usuario"),
        Column("accion", "Acción"),
        Column("total", "Total"),
    )


@pytest.fixture(scope="module")
def sqlite_100k(tmp_path_factory: pytest.TempPathFactory) -> Iterator[sqlite3.Connection]:
    path = tmp_path_factory.mktemp("perf-table") / "eventos.db"
    connection = sqlite3.connect(str(path))
    connection.execute(
        "CREATE TABLE eventos ("
        "id INTEGER PRIMARY KEY, usuario TEXT NOT NULL, accion TEXT NOT NULL, total INTEGER NOT NULL)"
    )
    connection.executemany(
        "INSERT INTO eventos (usuario, accion, total) VALUES (?, ?, ?)",
        (
            (f"user-{index:06d}", "login" if index % 3 else "process", index % 1000)
            for index in range(ROWS)
        ),
    )
    connection.execute("CREATE INDEX idx_eventos_usuario ON eventos(usuario)")
    connection.commit()
    try:
        yield connection
    finally:
        connection.close()


def _source(connection: sqlite3.Connection) -> SqlitePageSource:
    return SqlitePageSource(
        connection,
        "eventos",
        _columns(),
        search_columns=("usuario", "accion"),
    )


def test_model_never_materializes_the_full_table(
    qt_app: object, sqlite_100k: sqlite3.Connection
) -> None:
    model = PagedTableModel(_source(sqlite_100k), _columns(), page_size=200)

    assert model.total_rows == ROWS
    assert model.rowCount() == 200
    assert model.page_count == ROWS // 200


def test_page_fetch_is_under_100ms(
    qt_app: object,
    sqlite_100k: sqlite3.Connection,
    benchmark: pytest.BenchmarkFixture,
) -> None:
    source = _source(sqlite_100k)

    def fetch_middle_page() -> int:
        page = source.fetch(offset=50_000, limit=200, sort_key="usuario", descending=True)
        return len(page)

    assert benchmark(fetch_middle_page) == 200
    mean = benchmark.stats.stats.mean
    assert mean < 0.1, f"media={mean * 1000:.1f} ms"


def test_sorted_traversal_is_consistent_across_pages(
    qt_app: object, sqlite_100k: sqlite3.Connection
) -> None:
    source = _source(sqlite_100k)
    first = source.fetch(offset=0, limit=50, sort_key="usuario", descending=False)
    second = source.fetch(offset=50, limit=50, sort_key="usuario", descending=False)

    assert first[-1]["usuario"] < second[0]["usuario"]
    assert len({row["id"] for row in first} & {row["id"] for row in second}) == 0


@pytest.mark.parametrize("page_size", [1, 7, 100, 1000])
def test_pages_partition_the_dataset(qt_app: object, page_size: int) -> None:
    rows = [{"id": index} for index in range(257)]
    source = SequencePageSource(rows)
    model = PagedTableModel(source, (Column("id", "ID"),), page_size=page_size)

    seen: list[object] = []
    for page in range(model.page_count):
        model.set_page(page)
        seen.extend(row["id"] for row in model.rows)

    assert seen == list(range(257))


@given(
    st.lists(st.integers(min_value=0, max_value=10_000), max_size=60, unique=True),
    st.integers(min_value=0, max_value=40),
    st.integers(min_value=1, max_value=12),
)
@settings(max_examples=50, deadline=None)
def test_sequence_windows_match_slicing(values: list[int], offset: int, limit: int) -> None:
    rows = [{"id": value} for value in values]
    source = SequencePageSource(rows)

    page = source.fetch(offset=offset, limit=limit)

    assert list(page) == rows[offset : offset + limit]
    assert source.count() == len(rows)


@given(
    st.lists(st.integers(min_value=0, max_value=10_000), max_size=40, unique=True),
    st.integers(min_value=1, max_value=8),
)
@settings(max_examples=30, deadline=None)
def test_sorted_pages_are_globally_ordered(values: list[int], limit: int) -> None:
    rows = [{"id": value} for value in values]
    source = SequencePageSource(rows)

    collected: list[int] = []
    offset = 0
    while True:
        page = source.fetch(offset=offset, limit=limit, sort_key="id", descending=True)
        if not page:
            break
        collected.extend(int(row["id"]) for row in page)  # type: ignore[arg-type]
        offset += limit

    assert collected == sorted(values, reverse=True)
