"""Runner de migraciones aditivas con checksum, backup y ``--dry-run``.

Garantías:

* ``schema_migrations`` registra versión, descripción, checksum y duración.
* Cada migración se aplica dentro de una transacción; si falla, se revierte.
* Antes de migrar se crea un backup con la API de backup de SQLite (incluye WAL)
  y se verifica ``PRAGMA integrity_check``.
* ``dry_run`` trabaja sobre una copia temporal y nunca modifica la fuente.
* Una migración ya aplicada cuyo fichero cambió provoca un error (drift).
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forensic_core import __version__
from forensic_core.ports.clock import Clock, SystemClock
from forensic_core.storage.connection import Database

_MIGRATION_RE = re.compile(r"^(?P<version>\d{4})_(?P<name>[a-z0-9_]+)\.sql$")
_TRANSACTION_CONTROL = re.compile(r"(?im)^\s*(BEGIN|COMMIT|ROLLBACK)\b")
_SCHEMA_MIGRATIONS_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version       INTEGER PRIMARY KEY,
    description   TEXT NOT NULL,
    applied_at    TEXT NOT NULL,
    checksum      TEXT NOT NULL,
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    runner_version TEXT NOT NULL DEFAULT ''
);
"""
_PROJECT_MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "migrations"
_PACKAGED_MIGRATIONS_DIR = Path(__file__).resolve().parent / "sql"
_DEFAULT_MIGRATIONS_DIR = (
    _PROJECT_MIGRATIONS_DIR if _PROJECT_MIGRATIONS_DIR.is_dir() else _PACKAGED_MIGRATIONS_DIR
)


class MigrationError(RuntimeError):
    """Error base del runner de migraciones."""


class MigrationChecksumError(MigrationError):
    """El checksum de una migración aplicada no coincide con el fichero."""


class MigrationIntegrityError(MigrationError):
    """La verificación de integridad de SQLite falló."""


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    path: Path
    checksum: str

    @property
    def description(self) -> str:
        return self.name.replace("_", " ")

    @property
    def filename(self) -> str:
        return self.path.name


@dataclass(frozen=True, slots=True)
class AppliedMigration:
    version: int
    description: str
    applied_at: str
    checksum: str
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "description": self.description,
            "applied_at": self.applied_at,
            "checksum": self.checksum,
            "duration_ms": self.duration_ms,
        }


@dataclass(frozen=True, slots=True)
class ChecksumError:
    version: int
    description: str
    expected: str
    actual: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "description": self.description,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True, slots=True)
class MigrationStatus:
    applied: list[AppliedMigration] = field(default_factory=list)
    pending: list[Migration] = field(default_factory=list)
    checksum_errors: list[ChecksumError] = field(default_factory=list)

    @property
    def is_up_to_date(self) -> bool:
        return not self.pending and not self.checksum_errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "up_to_date": self.is_up_to_date,
            "applied": [item.to_dict() for item in self.applied],
            "pending": [
                {"version": item.version, "description": item.description} for item in self.pending
            ],
            "checksum_errors": [item.to_dict() for item in self.checksum_errors],
        }


@dataclass(frozen=True, slots=True)
class MigrationReport:
    db_path: Path
    dry_run: bool
    pending_before: list[Migration]
    applied: list[AppliedMigration]
    backup_path: Path | None
    integrity_ok: bool
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "db_path": str(self.db_path),
            "dry_run": self.dry_run,
            "pending_before": [
                {"version": item.version, "description": item.description}
                for item in self.pending_before
            ],
            "applied": [item.to_dict() for item in self.applied],
            "backup_path": str(self.backup_path) if self.backup_path else None,
            "integrity_ok": self.integrity_ok,
            "duration_ms": self.duration_ms,
            "runner_version": __version__,
        }


class MigrationRunner:
    """Descubre, verifica y aplica migraciones SQL versionadas."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        migrations_dir: str | Path | None = None,
        backup_dir: str | Path | None = None,
        clock: Clock | None = None,
        backup_before_migration: bool = True,
        strict_checksums: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.migrations_dir = Path(migrations_dir or _DEFAULT_MIGRATIONS_DIR)
        self.backup_dir = Path(backup_dir or self.db_path.parent / "backup")
        self.clock = clock or SystemClock()
        self.backup_before_migration = backup_before_migration
        self.strict_checksums = strict_checksums

    # ── Descubrimiento ─────────────────────────────────────────────────────
    def discover(self) -> list[Migration]:
        """Lee ``NNNN_descripcion.sql`` y calcula su checksum SHA-256."""

        if not self.migrations_dir.is_dir():
            raise MigrationError(f"Directorio de migraciones no encontrado: {self.migrations_dir}")

        migrations: list[Migration] = []
        seen: dict[int, Path] = {}
        for path in sorted(self.migrations_dir.glob("*.sql")):
            match = _MIGRATION_RE.match(path.name)
            if not match:
                raise MigrationError(
                    f"Nombre de migración inválido: {path.name}. "
                    "Formato esperado: NNNN_descripcion.sql"
                )
            version = int(match.group("version"))
            if version in seen:
                raise MigrationError(
                    f"Versión de migración duplicada {version}: {seen[version].name} y {path.name}"
                )
            seen[version] = path
            migrations.append(
                Migration(
                    version=version,
                    name=match.group("name"),
                    path=path,
                    checksum=hashlib.sha256(path.read_bytes()).hexdigest(),
                )
            )

        if not migrations:
            raise MigrationError(f"No hay migraciones en {self.migrations_dir}")
        return migrations

    # ── Estado ─────────────────────────────────────────────────────────────
    def status(self) -> MigrationStatus:
        migrations = self.discover()
        applied = self._read_applied(self.db_path) if self.db_path.exists() else {}
        pending = [item for item in migrations if item.version not in applied]
        checksum_errors = self._checksum_errors(applied, migrations)
        return MigrationStatus(
            applied=sorted(applied.values(), key=lambda item: item.version),
            pending=pending,
            checksum_errors=checksum_errors,
        )

    # ── Migración ──────────────────────────────────────────────────────────
    def migrate(self, *, dry_run: bool = False) -> MigrationReport:
        started = time.perf_counter()
        migrations = self.discover()
        applied_before = self._read_applied(self.db_path) if self.db_path.exists() else {}
        pending_before = [item for item in migrations if item.version not in applied_before]
        checksum_errors = self._checksum_errors(applied_before, migrations)
        if checksum_errors:
            details = ", ".join(f"{item.version} ({item.description})" for item in checksum_errors)
            raise MigrationChecksumError(f"Checksum alterado en migraciones aplicadas: {details}")

        temp_dir: tempfile.TemporaryDirectory[str] | None = None
        target = self.db_path
        backup_path: Path | None = None

        try:
            if dry_run:
                temp_dir = tempfile.TemporaryDirectory(prefix="forensic-migrate-")
                target = Path(temp_dir.name) / "dry-run.db"
                if self.db_path.exists():
                    self._copy_database(self.db_path, target)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                if (
                    pending_before
                    and self.db_path.exists()
                    and self.db_path.stat().st_size > 0
                    and self.backup_before_migration
                ):
                    backup_path = self._create_backup(pending_before[0].version)

            integrity_ok = self._integrity_check(target)
            if not integrity_ok:
                raise MigrationIntegrityError(
                    f"integrity_check falló para {target}; se aborta la migración"
                )

            applied_rows: list[AppliedMigration] = []
            with Database(target).transaction(immediate=True) as conn:
                conn.executescript(_SCHEMA_MIGRATIONS_DDL)
                applied_now = self._read_applied_from_connection(conn)
                self._raise_on_checksum_errors(applied_now, migrations)
                for migration in migrations:
                    if migration.version in applied_now:
                        continue
                    applied_rows.append(self._apply_one(conn, migration))

            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return MigrationReport(
                db_path=self.db_path,
                dry_run=dry_run,
                pending_before=pending_before,
                applied=applied_rows,
                backup_path=backup_path,
                integrity_ok=integrity_ok,
                duration_ms=elapsed_ms,
            )
        finally:
            if temp_dir is not None:
                temp_dir.cleanup()

    def _apply_one(self, conn: sqlite3.Connection, migration: Migration) -> AppliedMigration:
        sql = migration.path.read_text(encoding="utf-8")
        if _TRANSACTION_CONTROL.search(sql):
            raise MigrationError(
                f"{migration.filename} contiene control de transacciones; "
                "el runner gestiona BEGIN/COMMIT"
            )

        started = time.perf_counter()
        try:
            conn.executescript(f"BEGIN IMMEDIATE;\n{sql}\n")
            duration_ms = int((time.perf_counter() - started) * 1000)
            conn.execute(
                """
                INSERT INTO schema_migrations
                    (version, description, applied_at, checksum, duration_ms, runner_version)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    migration.version,
                    migration.description,
                    self.clock.utc_now().isoformat(),
                    migration.checksum,
                    duration_ms,
                    __version__,
                ),
            )
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise MigrationError(f"Fallo aplicando {migration.filename}: {exc}") from exc

        return AppliedMigration(
            version=migration.version,
            description=migration.description,
            applied_at=self.clock.utc_now().isoformat(),
            checksum=migration.checksum,
            duration_ms=duration_ms,
        )

    # ── Helpers ────────────────────────────────────────────────────────────
    @contextmanager
    def _connect(self, path: Path, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        with Database(path).connect(readonly=readonly) as conn:
            yield conn

    def _read_applied(self, path: Path) -> dict[int, AppliedMigration]:
        if not path.exists():
            return {}
        with self._connect(path, readonly=True) as conn:
            return self._read_applied_from_connection(conn)

    def _read_applied_from_connection(
        self, conn: sqlite3.Connection
    ) -> dict[int, AppliedMigration]:
        try:
            rows = conn.execute(
                """
                SELECT version, description, applied_at, checksum, duration_ms
                FROM schema_migrations ORDER BY version
                """
            ).fetchall()
        except sqlite3.OperationalError:
            return {}
        return {
            int(row["version"]): AppliedMigration(
                version=int(row["version"]),
                description=str(row["description"]),
                applied_at=str(row["applied_at"]),
                checksum=str(row["checksum"]),
                duration_ms=int(row["duration_ms"]),
            )
            for row in rows
        }

    def _checksum_errors(
        self,
        applied: dict[int, AppliedMigration],
        migrations: list[Migration],
    ) -> list[ChecksumError]:
        by_version = {item.version: item for item in migrations}
        errors: list[ChecksumError] = []
        for version, record in applied.items():
            source = by_version.get(version)
            if source is None:
                if self.strict_checksums:
                    errors.append(
                        ChecksumError(
                            version=version,
                            description=record.description,
                            expected=record.checksum,
                            actual="missing",
                        )
                    )
                continue
            if source.checksum != record.checksum:
                errors.append(
                    ChecksumError(
                        version=version,
                        description=record.description,
                        expected=record.checksum,
                        actual=source.checksum,
                    )
                )
        return errors

    def _raise_on_checksum_errors(
        self,
        applied: dict[int, AppliedMigration],
        migrations: list[Migration],
    ) -> None:
        errors = self._checksum_errors(applied, migrations)
        if errors:
            details = ", ".join(f"{item.version} ({item.description})" for item in errors)
            raise MigrationChecksumError(f"Checksum alterado en migraciones: {details}")

    def _integrity_check(self, path: Path) -> bool:
        if not path.exists():
            return True
        with self._connect(path, readonly=True) as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
        return bool(row and str(row[0]).lower() == "ok")

    def _create_backup(self, next_version: int) -> Path:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp = self.clock.utc_now().strftime("%Y%m%dT%H%M%SZ")
        backup_path = self.backup_dir / f"pre_migration_{next_version:04d}_{timestamp}.db"
        self._copy_database(self.db_path, backup_path)
        if not self._integrity_check(backup_path):
            raise MigrationIntegrityError(f"El backup no supera integrity_check: {backup_path}")
        return backup_path

    def _copy_database(self, source: Path, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        source_conn = sqlite3.connect(str(source))
        destination_conn = sqlite3.connect(str(destination))
        try:
            source_conn.backup(destination_conn)
        finally:
            destination_conn.close()
            source_conn.close()
