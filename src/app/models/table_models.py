"""Modelos de tabla virtualizados y paginados para PyQt6 (F1-08).

La UI nunca carga la tabla completa: el modelo pide una página (``LIMIT/OFFSET``)
al origen y el ordenamiento se resuelve en el servidor. Hay dos orígenes:

* ``SequencePageSource``: en memoria, útil para tests, previsualizaciones y
  catálogos pequeños.
* ``SqlitePageSource``: ``COUNT`` + ``SELECT ... LIMIT ? OFFSET ?`` con
  ordenamiento por lista blanca y búsqueda parametrizada.

``PagedTableModel`` solo expone las filas de la página actual, por lo que una
tabla de 100 000 filas cuesta lo mismo que una de 200.
"""

from __future__ import annotations

import math
import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, Qt, pyqtSignal

__all__ = [
    "Column",
    "PageSource",
    "PagedTableModel",
    "SequencePageSource",
    "SqlitePageSource",
]

DEFAULT_PAGE_SIZE = 200
_NO_PARENT = QModelIndex()

_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_EXPRESSION = re.compile(r"^[A-Za-z0-9_ .,()'\-]+$")

Row = Mapping[str, object]


@dataclass(frozen=True, slots=True)
class Column:
    """Columna visible: clave de datos, título y expresión SQL opcional."""

    key: str
    title: str
    sql: str | None = None
    sortable: bool = True
    align: Qt.AlignmentFlag = field(
        default_factory=lambda: Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
    )
    formatter: Callable[[object], str] | None = None

    def format(self, value: object) -> str:
        if self.formatter is not None:
            return self.formatter(value)
        return format_value(value)


@runtime_checkable
class PageSource(Protocol):
    """Origen paginado; devuelve solo la página solicitada."""

    def count(self, *, search: str = "") -> int: ...

    def fetch(
        self,
        *,
        offset: int,
        limit: int,
        sort_key: str | None = None,
        descending: bool = False,
        search: str = "",
    ) -> Sequence[Row]: ...


def format_value(value: object) -> str:
    """Formato de presentación estable para celdas."""

    if value is None:
        return ""
    if isinstance(value, bool):
        return "sí" if value else "no"
    if isinstance(value, float):
        return f"{value:,.2f}"
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


class SequencePageSource:
    """Origen paginado sobre una secuencia en memoria."""

    def __init__(
        self,
        rows: Sequence[Row],
        *,
        search_keys: Sequence[str] | None = None,
    ) -> None:
        self._rows = list(rows)
        self._search_keys = tuple(search_keys) if search_keys else None

    def count(self, *, search: str = "") -> int:
        return len(self._filtered(search))

    def fetch(
        self,
        *,
        offset: int,
        limit: int,
        sort_key: str | None = None,
        descending: bool = False,
        search: str = "",
    ) -> Sequence[Row]:
        rows = self._filtered(search)
        if sort_key:
            rows = sorted(rows, key=lambda row: _sort_key(row.get(sort_key)), reverse=descending)
        return rows[offset : offset + limit]

    def _filtered(self, search: str) -> list[Row]:
        term = search.strip().casefold()
        if not term:
            return self._rows
        keys = self._search_keys
        result: list[Row] = []
        for row in self._rows:
            values = (row.get(key) for key in keys) if keys else row.values()
            if any(term in format_value(value).casefold() for value in values):
                result.append(row)
        return result

    def replace_rows(self, rows: Sequence[Row]) -> None:
        """Sustituye el contenido en memoria (altas o bajas de una previsualización)."""

        self._rows = list(rows)


class SqlitePageSource:
    """Origen paginado sobre SQLite con ``LIMIT/OFFSET`` y orden en servidor."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        table: str,
        columns: Sequence[Column],
        *,
        search_columns: Sequence[str] | None = None,
        where: str = "",
        where_params: Sequence[object] = (),
    ) -> None:
        if not _SAFE_IDENTIFIER.match(table):
            raise ValueError(f"Nombre de tabla inválido: {table!r}")
        if not columns:
            raise ValueError("Debe declararse al menos una columna.")
        self._connection = connection
        self._table = table
        self._columns = {column.key: column for column in columns}
        for column in columns:
            if column.sql is None and not _SAFE_IDENTIFIER.match(column.key):
                raise ValueError(f"Nombre de columna inválido: {column.key!r}")
            if column.sql is not None and not _SAFE_EXPRESSION.match(column.sql):
                raise ValueError(f"Expresión SQL insegura para {column.key!r}.")
        self._search = tuple(search_columns or ())
        for key in self._search:
            self._require_column(key)
        self._where = where.strip()
        if self._where and not _SAFE_EXPRESSION.match(self._where):
            raise ValueError("Cláusula where contiene caracteres no permitidos.")
        self._where_params = tuple(where_params)

    def count(self, *, search: str = "") -> int:
        sql, params = self._select(search, count_only=True)
        row = self._connection.execute(sql, params).fetchone()
        return int(row[0]) if row is not None else 0

    def fetch(
        self,
        *,
        offset: int,
        limit: int,
        sort_key: str | None = None,
        descending: bool = False,
        search: str = "",
    ) -> Sequence[Row]:
        if offset < 0 or limit < 1:
            raise ValueError("offset >= 0 y limit >= 1.")
        order = self._order_clause(sort_key, descending)
        sql, params = self._select(search, suffix=f"{order} LIMIT ? OFFSET ?")
        params.extend([limit, offset])
        keys = tuple(self._columns)
        rows = self._connection.execute(sql, params).fetchall()
        return [dict(zip(keys, row, strict=True)) for row in rows]

    # -- interno --------------------------------------------------------
    def _select(
        self,
        search: str,
        *,
        count_only: bool = False,
        suffix: str = "",
    ) -> tuple[str, list[object]]:
        if count_only:
            projection = "COUNT(*)"
        else:
            projection = ", ".join(self._expression(column) for column in self._columns.values())
        clauses: list[str] = []
        params: list[object] = list(self._where_params)
        if self._where:
            clauses.append(f"({self._where})")
        term = search.strip()
        if term and self._search:
            like = f"%{term.casefold()}%"
            matches = [
                f"LOWER(CAST({self._expression(self._columns[key])} AS TEXT)) LIKE ?"
                for key in self._search
            ]
            clauses.append("(" + " OR ".join(matches) + ")")
            params.extend([like] * len(matches))
        query = f"SELECT {projection} FROM {self._table}"  # nosec B608
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        return query + (f" {suffix}" if suffix else ""), params

    def _order_clause(self, sort_key: str | None, descending: bool) -> str:
        column = self._columns.get(sort_key or "", next(iter(self._columns.values())))
        if not column.sortable:
            column = next(iter(self._columns.values()))
        direction = "DESC" if descending else "ASC"
        return f"ORDER BY {self._expression(column)} {direction}"

    def _expression(self, column: Column) -> str:
        return column.sql if column.sql is not None else f'"{column.key}"'

    def _require_column(self, key: str) -> Column:
        try:
            return self._columns[key]
        except KeyError as exc:
            raise ValueError(f"Columna desconocida: {key!r}") from exc


class PagedTableModel(QAbstractTableModel):
    """``QAbstractTableModel`` que solo materializa la página actual."""

    pageChanged = pyqtSignal(int)
    totalChanged = pyqtSignal(int)
    loadFailed = pyqtSignal(str)

    def __init__(
        self,
        source: PageSource,
        columns: Sequence[Column],
        *,
        page_size: int = DEFAULT_PAGE_SIZE,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        if page_size < 1:
            raise ValueError("page_size debe ser >= 1.")
        if not columns:
            raise ValueError("Debe declararse al menos una columna.")
        self._source = source
        self._columns = list(columns)
        self._page_size = page_size
        self._page = 0
        self._total = 0
        self._rows: list[Row] = []
        self._sort_key: str | None = None
        self._descending = False
        self._search = ""
        self.last_error = ""
        self._reload()

    # -- propiedades ----------------------------------------------------
    @property
    def columns(self) -> tuple[Column, ...]:
        return tuple(self._columns)

    @property
    def rows(self) -> tuple[Row, ...]:
        return tuple(self._rows)

    @property
    def total_rows(self) -> int:
        return self._total

    @property
    def page(self) -> int:
        return self._page

    @property
    def page_size(self) -> int:
        return self._page_size

    @property
    def page_count(self) -> int:
        if self._total <= 0:
            return 1
        return max(1, math.ceil(self._total / self._page_size))

    @property
    def search(self) -> str:
        return self._search

    @property
    def sort_key(self) -> str | None:
        return self._sort_key

    @property
    def descending(self) -> bool:
        return self._descending

    @property
    def offset(self) -> int:
        return self._page * self._page_size

    def page_label(self) -> str:
        """Rango visible legible, p. ej. ``1-200 de 1.234``."""

        if self._total == 0:
            return "0 de 0"
        start = self.offset + 1
        end = min(self.offset + len(self._rows), self._total)
        return f"{start:,}-{end:,} de {self._total:,}"

    # -- API de datos ---------------------------------------------------
    def rowCount(self, parent: QModelIndex = _NO_PARENT) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = _NO_PARENT) -> int:
        if parent.isValid():
            return 0
        return len(self._columns)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        if index.row() >= len(self._rows) or index.column() >= len(self._columns):
            return None
        row = self._rows[index.row()]
        column = self._columns[index.column()]
        value = _row_value(row, column.key)
        if role == Qt.ItemDataRole.DisplayRole:
            return column.format(value)
        if role == Qt.ItemDataRole.ToolTipRole:
            return column.format(value) or None
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return int(column.align)
        if role == Qt.ItemDataRole.UserRole:
            return value
        return None

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self._columns):
                return self._columns[section].title
            return None
        return self.offset + section + 1

    def flags(self, index: QModelIndex) -> Qt.ItemFlag:
        if not index.isValid():
            return Qt.ItemFlag.NoItemFlags
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    # -- navegación y orden ---------------------------------------------
    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        if not (0 <= column < len(self._columns)):
            return
        target = self._columns[column]
        if not target.sortable:
            return
        self._sort_key = target.key
        self._descending = order == Qt.SortOrder.DescendingOrder
        self._page = 0
        self._reload()
        self.pageChanged.emit(self._page)

    def set_search(self, text: str) -> None:
        normalized = text.strip()
        if normalized == self._search:
            return
        self._search = normalized
        self._page = 0
        self._reload()
        self.pageChanged.emit(self._page)

    def set_page(self, page: int) -> bool:
        target = max(0, min(page, self.page_count - 1))
        if target == self._page:
            return False
        self._page = target
        self._reload()
        self.pageChanged.emit(self._page)
        return True

    def next_page(self) -> bool:
        return self.set_page(self._page + 1)

    def previous_page(self) -> bool:
        return self.set_page(self._page - 1)

    def set_page_size(self, page_size: int) -> None:
        if page_size < 1:
            raise ValueError("page_size debe ser >= 1.")
        if page_size == self._page_size:
            return
        first_row = self.offset
        self._page_size = page_size
        self._page = first_row // page_size
        self._reload()
        self.pageChanged.emit(self._page)

    def refresh(self) -> None:
        """Recarga la página actual (tras altas/bajas o cambio externo)."""

        self._page = max(0, min(self._page, self.page_count - 1))
        self._reload()

    def reload(self) -> None:
        """Alias de :meth:`refresh`."""

        self.refresh()

    # -- interno --------------------------------------------------------
    def _reload(self) -> None:
        previous_total = self._total
        previous_page = self._page
        error: str | None = None
        self.beginResetModel()
        try:
            total = self._source.count(search=self._search)
            self._total = total
            if total == 0:
                self._rows = []
            else:
                max_page = max(0, math.ceil(total / self._page_size) - 1)
                self._page = min(self._page, max_page)
                fetched = self._source.fetch(
                    offset=self.offset,
                    limit=self._page_size,
                    sort_key=self._sort_key,
                    descending=self._descending,
                    search=self._search,
                )
                self._rows = list(fetched)
            self.last_error = ""
        except Exception as exc:  # el modelo nunca debe tumbar la UI
            self._rows = []
            self.last_error = str(exc) or type(exc).__name__
            error = self.last_error
        finally:
            self.endResetModel()

        if error is not None:
            self.loadFailed.emit(error)
        if self._total != previous_total:
            self.totalChanged.emit(self._total)
        if self._page != previous_page:
            self.pageChanged.emit(self._page)


def _row_value(row: Row, key: str) -> object:
    return row.get(key)


def _sort_key(value: object) -> tuple[int, float, str]:
    if value is None:
        return (2, 0.0, "")
    if isinstance(value, bool):
        return (0, float(value), "")
    if isinstance(value, (int, float)):
        return (0, float(value), "")
    return (1, 0.0, str(value).casefold())
