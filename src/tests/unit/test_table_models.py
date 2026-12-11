"""F1-08: modelo de tabla paginado, orden en servidor y búsqueda."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator

import pytest
from app.models.table_models import (
    Column,
    PagedTableModel,
    SequencePageSource,
    SqlitePageSource,
    format_value,
)
from PyQt6.QtCore import QModelIndex, Qt
from PyQt6.QtWidgets import QApplication

pytestmark = pytest.mark.ui


@pytest.fixture(scope="module")
def qt_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["forensic-suite-tests"])
    return app


def _rows(count: int = 1000) -> list[dict[str, object]]:
    return [
        {
            "id": index,
            "username": f"user-{index:04d}",
            "role": "admin" if index % 10 == 0 else "analyst",
            "score": float(index % 7),
        }
        for index in range(count)
    ]


def _columns() -> tuple[Column, ...]:
    return (
        Column("id", "ID", align=_right()),
        Column("username", "Usuario"),
        Column("role", "Rol"),
        Column("score", "Score", formatter=lambda value: f"{value:.1f}"),
    )


def _right() -> Qt.AlignmentFlag:
    return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter


def _model(
    count: int = 1000, *, page_size: int = 200
) -> tuple[PagedTableModel, SequencePageSource]:
    source = SequencePageSource(_rows(count), search_keys=("username", "role"))
    return PagedTableModel(source, _columns(), page_size=page_size), source


def _display(model: PagedTableModel, row: int, column: int) -> object:
    return model.data(model.index(row, column), Qt.ItemDataRole.DisplayRole)


def test_first_page_is_the_only_materialized_rows(qt_app: QApplication) -> None:
    model, _ = _model(1000, page_size=200)

    assert model.rowCount() == 200
    assert model.columnCount() == 4
    assert model.total_rows == 1000
    assert model.page == 0
    assert model.page_count == 5
    assert len(model.rows) == 200
    assert _display(model, 0, 1) == "user-0000"
    assert _display(model, 199, 1) == "user-0199"
    assert model.page_label() == "1-200 de 1,000"


def test_navigation_loads_offset_slices(qt_app: QApplication) -> None:
    model, _ = _model(1000, page_size=200)
    pages: list[int] = []
    model.pageChanged.connect(pages.append)

    assert model.next_page() is True
    assert model.page == 1
    assert _display(model, 0, 0) == "200"
    assert _display(model, 199, 0) == "399"

    assert model.next_page() is True
    assert model.next_page() is True
    assert model.next_page() is True
    assert model.page == 4
    assert model.next_page() is False
    assert model.page == 4
    assert pages == [1, 2, 3, 4]

    assert model.previous_page() is True
    assert model.page == 3
    assert model.offset == 600


def test_last_page_is_partial(qt_app: QApplication) -> None:
    model, _ = _model(230, page_size=200)
    assert model.page_count == 2
    model.set_page(1)

    assert model.rowCount() == 30
    assert _display(model, 0, 0) == "200"
    assert model.page_label() == "201-230 de 230"


def test_sorting_is_server_side_and_resets_page(qt_app: QApplication) -> None:
    model, source = _model(1000, page_size=100)
    model.set_page(3)
    assert model.offset == 300

    model.sort(1, Qt.SortOrder.DescendingOrder)

    assert model.page == 0
    assert model.sort_key == "username"
    assert model.descending is True
    assert _display(model, 0, 1) == "user-0999"

    model.sort(1, Qt.SortOrder.AscendingOrder)
    assert _display(model, 0, 1) == "user-0000"

    # La página 2 del orden ascendente la resuelve el origen, no la UI.
    model.set_page(1)
    assert _display(model, 0, 1) == "user-0100"

    # Origen real: la lista completa nunca se pasa al modelo.
    page = source.fetch(offset=0, limit=2, sort_key="username", descending=True)
    assert [row["username"] for row in page] == ["user-0999", "user-0998"]


def test_search_filters_and_returns_to_first_page(qt_app: QApplication) -> None:
    model, _ = _model(1000, page_size=50)
    totals: list[int] = []
    model.totalChanged.connect(totals.append)
    model.set_page(2)

    model.set_search("admin")

    assert model.page == 0
    assert model.total_rows == 100
    assert all(row["role"] == "admin" for row in model.rows)
    assert totals[-1] == 100

    model.set_search("user-0042")
    assert model.total_rows == 1
    assert _display(model, 0, 1) == "user-0042"

    model.set_search("")
    assert model.total_rows == 1000


def test_page_size_keeps_first_visible_row(qt_app: QApplication) -> None:
    model, _ = _model(1000, page_size=100)
    model.set_page(3)  # filas 300-399

    model.set_page_size(50)

    assert model.page_size == 50
    assert model.page == 6  # 300 / 50
    assert model.offset == 300
    assert _display(model, 0, 0) == "300"

    with pytest.raises(ValueError):
        model.set_page_size(0)


def test_refresh_clamps_page_after_deletion(qt_app: QApplication) -> None:
    rows = _rows(25)
    source = SequencePageSource(rows)
    model = PagedTableModel(source, _columns(), page_size=10)
    model.set_page(2)
    assert model.rowCount() == 5

    source.replace_rows(rows[:15])
    model.refresh()

    assert model.page == 1
    assert model.total_rows == 15
    assert model.rowCount() == 5


def test_headers_alignment_and_roles(qt_app: QApplication) -> None:
    model, _ = _model(10, page_size=5)
    assert model.headerData(1, Qt.Orientation.Horizontal) == "Usuario"
    assert model.headerData(0, Qt.Orientation.Vertical) == 1
    assert model.headerData(99, Qt.Orientation.Horizontal) is None

    index = model.index(0, 0)
    assert model.data(index, Qt.ItemDataRole.TextAlignmentRole) == int(_right())
    assert model.data(index, Qt.ItemDataRole.UserRole) == 0
    assert model.data(index, Qt.ItemDataRole.ToolTipRole) == "0"
    assert model.flags(index) & Qt.ItemFlag.ItemIsSelectable

    invalid = QModelIndex()
    assert model.data(invalid) is None
    assert model.flags(invalid) == Qt.ItemFlag.NoItemFlags


def test_non_sortable_column_is_ignored(qt_app: QApplication) -> None:
    source = SequencePageSource(_rows(10))
    columns = (Column("id", "ID"), Column("username", "Usuario", sortable=False))
    model = PagedTableModel(source, columns, page_size=5)
    model.sort(0)

    model.sort(1, Qt.SortOrder.DescendingOrder)

    assert model.sort_key == "id"  # la columna 1 no es ordenable


def test_load_failure_is_reported_without_crashing(qt_app: QApplication) -> None:
    class BrokenSource:
        def count(self, *, search: str = "") -> int:
            raise sqlite3.OperationalError("base bloqueada")

        def fetch(self, **_: object) -> list[dict[str, object]]:
            raise AssertionError("no debe llamarse")

    errors: list[str] = []
    model = PagedTableModel(BrokenSource(), _columns(), page_size=10)
    model.loadFailed.connect(errors.append)
    model.refresh()

    assert model.rowCount() == 0
    assert "base bloqueada" in model.last_error
    assert errors and "base bloqueada" in errors[-1]


def test_format_value() -> None:
    assert format_value(None) == ""
    assert format_value(True) == "sí"
    assert format_value(1234) == "1,234"
    assert format_value(2.5) == "2.50"
    assert format_value("texto") == "texto"


@pytest.fixture()
def sqlite_db() -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(":memory:")
    connection.execute(
        "CREATE TABLE eventos (id INTEGER PRIMARY KEY, usuario TEXT, severidad TEXT, total INTEGER)"
    )
    connection.executemany(
        "INSERT INTO eventos (usuario, severidad, total) VALUES (?, ?, ?)",
        [
            ("ana", "alta", 30),
            ("luis", "baja", 10),
            ("sofia", "alta", 20),
            ("pablo", "media", 15),
            ("ana", "baja", 5),
        ],
    )
    connection.commit()
    try:
        yield connection
    finally:
        connection.close()


def _sqlite_columns() -> tuple[Column, ...]:
    return (
        Column("id", "ID"),
        Column("usuario", "Usuario"),
        Column("severidad", "Severidad"),
        Column("total", "Total", sql="total"),
    )


def test_sqlite_source_uses_limit_offset_and_safe_sort(sqlite_db: sqlite3.Connection) -> None:
    source = SqlitePageSource(
        sqlite_db,
        "eventos",
        _sqlite_columns(),
        search_columns=("usuario", "severidad"),
    )

    assert source.count() == 5
    assert source.count(search="ana") == 2
    assert source.count(search="alta") == 2

    page = source.fetch(offset=1, limit=2, sort_key="total", descending=True)
    assert [row["total"] for row in page] == [20, 15]

    searched = source.fetch(offset=0, limit=10, search="ANA", sort_key="id")
    assert [row["usuario"] for row in searched] == ["ana", "ana"]

    # Una clave desconocida cae en la primera columna, nunca se interpola.
    fallback = source.fetch(offset=0, limit=3, sort_key="; DROP TABLE eventos")
    assert [row["id"] for row in fallback] == [1, 2, 3]
    assert source.count() == 5


def test_sqlite_source_rejects_unsafe_configuration(sqlite_db: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="Expresión SQL insegura"):
        SqlitePageSource(
            sqlite_db,
            "eventos",
            (Column("id", "ID", sql="id; DROP TABLE eventos"),),
        )
    with pytest.raises(ValueError, match="Nombre de tabla inválido"):
        SqlitePageSource(sqlite_db, "eventos; DROP", _sqlite_columns())
    with pytest.raises(ValueError, match="Columna desconocida"):
        SqlitePageSource(sqlite_db, "eventos", _sqlite_columns(), search_columns=("nope",))


def test_model_over_sqlite_has_constant_page_cost(sqlite_db: sqlite3.Connection) -> None:
    sqlite_db.executemany(
        "INSERT INTO eventos (usuario, severidad, total) VALUES (?, ?, ?)",
        [(f"user-{index}", "baja", index) for index in range(5000)],
    )
    sqlite_db.commit()
    source = SqlitePageSource(sqlite_db, "eventos", _sqlite_columns(), search_columns=("usuario",))
    model = PagedTableModel(source, _sqlite_columns(), page_size=100)

    assert model.total_rows == 5005
    assert model.rowCount() == 100

    model.sort(3, Qt.SortOrder.DescendingOrder)
    assert _display(model, 0, 0) == "5,005"
    assert model.rowCount() == 100

    model.set_page(49)
    assert model.rowCount() == 100
    assert _display(model, 0, 3) == "99"
