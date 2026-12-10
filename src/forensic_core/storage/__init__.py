"""Persistencia: conexión SQLite, PRAGMAs y migraciones versionadas."""

from forensic_core.storage.connection import Database
from forensic_core.storage.migrations.runner import (
    AppliedMigration,
    ChecksumError,
    Migration,
    MigrationChecksumError,
    MigrationError,
    MigrationIntegrityError,
    MigrationReport,
    MigrationRunner,
    MigrationStatus,
)

__all__ = [
    "AppliedMigration",
    "ChecksumError",
    "Database",
    "Migration",
    "MigrationChecksumError",
    "MigrationError",
    "MigrationIntegrityError",
    "MigrationReport",
    "MigrationRunner",
    "MigrationStatus",
]
