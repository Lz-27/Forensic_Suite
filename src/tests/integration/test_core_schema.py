"""Esquema núcleo v2 (F2-05): tablas, FTS5, auditoría y unicidad."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from forensic_core.storage.migrations import MigrationRunner

pytestmark = pytest.mark.integration


def _migrated_db(tmp_path: Path, migrations_dir: Path) -> Path:
    db = tmp_path / "core.db"
    runner = MigrationRunner(
        db,
        migrations_dir=migrations_dir,
        backup_dir=tmp_path / "backup",
        backup_before_migration=False,
    )
    runner.migrate()
    return db


def _connect(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    return conn


def _seed_case_graph(conn: sqlite3.Connection) -> tuple[int, int]:
    conn.execute("INSERT INTO roles (nombre, permisos) VALUES ('Administrador', '{}')")
    role_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    conn.execute(
        "INSERT INTO usuarios (username, password_hash, salt, rol_id, activo)"
        " VALUES ('analyst', 'hash', 'salt', ?, 1)",
        (role_id,),
    )
    user_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    conn.execute(
        "INSERT INTO cases (case_number, title, created_at)"
        " VALUES ('CASE-2026-001', 'Caso demo', '2026-01-01T00:00:00+00:00')"
    )
    case_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    conn.execute(
        "INSERT INTO batches (case_id, user_id, source_path, started_at, status, tool_version)"
        " VALUES (?, ?, 'auth.log', '2026-01-01T00:00:00+00:00', 'running', '2.0')",
        (case_id, user_id),
    )
    batch_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    conn.commit()
    return case_id, batch_id


def _insert_event(
    conn: sqlite3.Connection,
    case_id: int,
    batch_id: int,
    message: str,
    *,
    severity: str = "high",
) -> int:
    conn.execute(
        """
        INSERT INTO events
            (case_id, batch_id, ingested_at, source_type, parser, severity, message, raw)
        VALUES (?, ?, '2026-01-01T00:00:00+00:00', 'syslog', 'syslog', ?, ?, ?)
        """,
        (case_id, batch_id, severity, message, f"raw:{message}"),
    )
    conn.commit()
    return int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])


def test_core_tables_exist(tmp_path: Path, migrations_dir: Path) -> None:
    db = _migrated_db(tmp_path, migrations_dir)
    conn = _connect(db)
    try:
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    finally:
        conn.close()

    assert {
        "cases",
        "case_members",
        "batches",
        "evidence",
        "events",
        "events_fts",
        "iocs",
        "ioc_occurrences",
        "rules",
        "alerts",
        "alert_comments",
        "alert_transitions",
        "cti_cache",
        "geoip_cache",
        "findings",
        "reports",
        "audit_log",
        "migration_jobs",
    } <= tables


def test_events_fts_stays_in_sync(tmp_path: Path, migrations_dir: Path) -> None:
    db = _migrated_db(tmp_path, migrations_dir)
    conn = _connect(db)
    try:
        case_id, batch_id = _seed_case_graph(conn)
        event_id = _insert_event(conn, case_id, batch_id, "Failed password for admin")

        hits = conn.execute(
            "SELECT rowid FROM events_fts WHERE events_fts MATCH 'password'"
        ).fetchall()
        assert [row[0] for row in hits] == [event_id]

        conn.execute(
            "UPDATE events SET message='Accepted publickey for admin',"
            " raw='raw:Accepted publickey for admin' WHERE id=?",
            (event_id,),
        )
        conn.commit()
        assert (
            conn.execute(
                "SELECT rowid FROM events_fts WHERE events_fts MATCH 'password'"
            ).fetchall()
            == []
        )
        assert [
            row[0]
            for row in conn.execute(
                "SELECT rowid FROM events_fts WHERE events_fts MATCH 'publickey'"
            )
        ] == [event_id]

        conn.execute("DELETE FROM events WHERE id=?", (event_id,))
        conn.commit()
        assert (
            conn.execute(
                "SELECT rowid FROM events_fts WHERE events_fts MATCH 'publickey'"
            ).fetchall()
            == []
        )
    finally:
        conn.close()


def test_audit_log_is_append_only(tmp_path: Path, migrations_dir: Path) -> None:
    db = _migrated_db(tmp_path, migrations_dir)
    conn = _connect(db)
    try:
        conn.execute(
            "INSERT INTO audit_log (ts, action, prev_hash, hash)"
            " VALUES ('2026-01-01T00:00:00+00:00', 'login', '0', 'abc')"
        )
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_log SET action='tampered' WHERE id=1")
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_log WHERE id=1")
        conn.rollback()
    finally:
        conn.close()


def test_evidence_is_unique_per_case_and_hash(tmp_path: Path, migrations_dir: Path) -> None:
    db = _migrated_db(tmp_path, migrations_dir)
    conn = _connect(db)
    try:
        case_id, _ = _seed_case_graph(conn)
        payload = (
            case_id,
            "original.log",
            "original.log",
            128,
            "a" * 64,
            "b" * 128,
        )
        conn.execute(
            """
            INSERT INTO evidence
                (case_id, original_path, filename, size_bytes, sha256, sha512)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            payload,
        )
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO evidence
                    (case_id, original_path, filename, size_bytes, sha256, sha512)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                payload,
            )
    finally:
        conn.close()


def test_legacy_views_exist(tmp_path: Path, migrations_dir: Path) -> None:
    db = _migrated_db(tmp_path, migrations_dir)
    conn = _connect(db)
    try:
        views = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='view'")}
    finally:
        conn.close()

    assert {
        "v_legacy_lotes_analisis",
        "v_legacy_archivos_inventario",
        "v_legacy_eventos_alertas",
        "v_legacy_indicadores_ioc",
    } <= views


def test_legacy_views_expose_core_rows(tmp_path: Path, migrations_dir: Path) -> None:
    db = _migrated_db(tmp_path, migrations_dir)
    conn = _connect(db)
    try:
        case_id, batch_id = _seed_case_graph(conn)
        event_id = _insert_event(conn, case_id, batch_id, "Failed password")
        conn.execute(
            """
            INSERT INTO evidence
                (case_id, batch_id, original_path, filename, size_bytes, sha256, sha512)
            VALUES (?, ?, 'auth.log', 'auth.log', 128, ?, ?)
            """,
            (case_id, batch_id, "a" * 64, "b" * 128),
        )
        conn.execute(
            """
            INSERT INTO alerts
                (case_id, rule_id, event_id, severity, title, dedup_key, created_at, updated_at)
            VALUES (?, 'r-1', ?, 'high', 'Fuerza bruta', 'd-1', '2026-01-01', '2026-01-01')
            """,
            (case_id, event_id),
        )
        conn.execute(
            """
            INSERT INTO iocs
                (case_id, type, value, value_norm, first_seen, last_seen, count)
            VALUES (?, 'ipv4', '10.0.0.5', '10.0.0.5', '2026-01-01', '2026-01-01', 2)
            """,
            (case_id,),
        )
        ioc_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
        conn.execute(
            "INSERT INTO ioc_occurrences (ioc_id, event_id, line_no) VALUES (?, ?, 1)",
            (ioc_id, event_id),
        )
        conn.commit()

        batch_row = conn.execute(
            "SELECT total_archivos, total_iocs, total_alertas FROM v_legacy_lotes_analisis"
            " WHERE id = ?",
            (batch_id,),
        ).fetchone()
        evidence_row = conn.execute(
            "SELECT hash_sha256, lote_id FROM v_legacy_archivos_inventario"
        ).fetchone()
        alert_row = conn.execute(
            "SELECT regla_id, archivo_id FROM v_legacy_eventos_alertas"
        ).fetchone()
        ioc_row = conn.execute("SELECT valor, frecuencia FROM v_legacy_indicadores_ioc").fetchone()
    finally:
        conn.close()

    assert tuple(batch_row) == (1, 1, 1)
    assert evidence_row["lote_id"] == batch_id
    assert evidence_row["hash_sha256"] == "a" * 64
    assert alert_row["regla_id"] == "r-1"
    assert ioc_row["valor"] == "10.0.0.5"
    assert ioc_row["frecuencia"] == 2
