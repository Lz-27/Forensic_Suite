"""F1-09: Unit of Work, lotes y transacciones."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from forensic_core.storage.connection import Database
from forensic_core.storage.uow import UnitOfWork, iter_batches

pytestmark = pytest.mark.integration


def _database(tmp_path: Path) -> Database:
    return Database(tmp_path / "uow.db")


def _schema(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute(
            "CREATE TABLE eventos (id INTEGER PRIMARY KEY AUTOINCREMENT, valor TEXT NOT NULL)"
        )


def test_commit_on_success(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _schema(db)

    with UnitOfWork(db) as uow:
        uow.execute("INSERT INTO eventos (valor) VALUES (?)", ("uno",))
        assert uow.fetchone("SELECT COUNT(*) AS total FROM eventos")["total"] == 1

    with db.connect(readonly=True) as conn:
        assert conn.execute("SELECT COUNT(*) FROM eventos").fetchone()[0] == 1


def test_rollback_on_exception(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _schema(db)

    with pytest.raises(RuntimeError), UnitOfWork(db) as uow:
        uow.execute("INSERT INTO eventos (valor) VALUES (?)", ("uno",))
        raise RuntimeError("fallo simulado")

    with db.connect(readonly=True) as conn:
        assert conn.execute("SELECT COUNT(*) FROM eventos").fetchone()[0] == 0


def test_executemany_batched_inserts_all_rows(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _schema(db)
    rows = [(f"evento-{index}",) for index in range(25)]

    with UnitOfWork(db, batch_size=7) as uow:
        inserted = uow.executemany("INSERT INTO eventos (valor) VALUES (?)", rows)
        assert inserted == 25
        assert uow.fetchone("SELECT COUNT(*) AS total FROM eventos")["total"] == 25

    with db.connect(readonly=True) as conn:
        assert conn.execute("SELECT COUNT(*) FROM eventos").fetchone()[0] == 25


def test_executemany_uses_batch_override(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _schema(db)
    with UnitOfWork(db, batch_size=100) as uow:
        assert (
            uow.executemany(
                "INSERT INTO eventos (valor) VALUES (?)",
                [(f"v{index}",) for index in range(5)],
                batch_size=2,
            )
            == 5
        )


def test_iter_batches() -> None:
    assert list(iter_batches(range(10), 3)) == [[0, 1, 2], [3, 4, 5], [6, 7, 8], [9]]
    assert list(iter_batches([], 3)) == []
    with pytest.raises(ValueError):
        list(iter_batches([1], 0))


def test_unit_of_work_lifecycle(tmp_path: Path) -> None:
    db = _database(tmp_path)
    uow = UnitOfWork(db)
    with pytest.raises(RuntimeError):
        _ = uow.conn

    with pytest.raises(ValueError):
        UnitOfWork(db, batch_size=0)

    with uow, pytest.raises(RuntimeError):
        uow.__enter__()
    with pytest.raises(RuntimeError):
        _ = uow.conn


def test_fetchall_and_fetchone(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _schema(db)
    with UnitOfWork(db) as uow:
        uow.execute("INSERT INTO eventos (valor) VALUES (?)", ("a",))
        uow.execute("INSERT INTO eventos (valor) VALUES (?)", ("b",))
        rows = uow.fetchall("SELECT valor FROM eventos ORDER BY id")
        assert [row["valor"] for row in rows] == ["a", "b"]
        assert uow.fetchone("SELECT valor FROM eventos WHERE id = ?", (2,))["valor"] == "b"
        assert uow.fetchone("SELECT valor FROM eventos WHERE id = ?", (99,)) is None


def test_foreign_keys_and_pragmas_are_enabled(tmp_path: Path) -> None:
    db = _database(tmp_path)
    with UnitOfWork(db) as uow:
        assert uow.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert str(uow.conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"


def test_database_rows_are_sqlite_rows(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _schema(db)
    with UnitOfWork(db) as uow:
        uow.execute("INSERT INTO eventos (valor) VALUES (?)", ("x",))
        row = uow.fetchone("SELECT * FROM eventos")
        assert isinstance(row, sqlite3.Row)
