"""
Forensic Suite SOC — Base de Datos: Inicialización, Migraciones y Seeder
==========================================================================
Gestiona la creación de tablas SQLite, migraciones y datos iniciales.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app.core.config import config
from app.core.constants import Role
from app.core.logger import get_logger

logger = get_logger("database")

# ─── DDL de Tablas ────────────────────────────────────────────────────────────

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre      TEXT NOT NULL UNIQUE,
    permisos    TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS usuarios (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    salt            TEXT NOT NULL,
    rol_id          INTEGER NOT NULL REFERENCES roles(id),
    activo          INTEGER NOT NULL DEFAULT 1,
    creado_en       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS auditoria_sesiones (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id      INTEGER NOT NULL REFERENCES usuarios(id),
    inicio_sesion   TEXT NOT NULL,
    fin_sesion      TEXT,
    ip_maquina      TEXT,
    acciones        TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS lotes_analisis (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id      INTEGER NOT NULL REFERENCES usuarios(id),
    ruta_carpeta    TEXT NOT NULL,
    fecha_analisis  TEXT NOT NULL DEFAULT (datetime('now')),
    total_archivos  INTEGER NOT NULL DEFAULT 0,
    total_iocs      INTEGER NOT NULL DEFAULT 0,
    total_alertas   INTEGER NOT NULL DEFAULT 0,
    estado          TEXT NOT NULL DEFAULT 'Pendiente'
);

CREATE TABLE IF NOT EXISTS archivos_inventario (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id             INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    nombre_archivo      TEXT NOT NULL,
    ruta_relativa       TEXT NOT NULL,
    extension           TEXT NOT NULL,
    tamano_bytes        INTEGER NOT NULL,
    fecha_modificacion  TEXT,
    hash_sha256         TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS indicadores_ioc (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id         INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    archivo_id      INTEGER NOT NULL REFERENCES archivos_inventario(id) ON DELETE CASCADE,
    tipo            TEXT NOT NULL,
    valor           TEXT NOT NULL,
    frecuencia      INTEGER NOT NULL DEFAULT 1,
    linea_numero    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS eventos_alertas (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id             INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    archivo_id          INTEGER NOT NULL REFERENCES archivos_inventario(id) ON DELETE CASCADE,
    nivel_severidad     TEXT NOT NULL,
    regla_id            TEXT NOT NULL,
    regla_nombre        TEXT NOT NULL,
    linea_contenido     TEXT NOT NULL,
    linea_numero        INTEGER NOT NULL,
    timestamp_evento    TEXT
);

CREATE TABLE IF NOT EXISTS hashes_integridad (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id             INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    archivo_id          INTEGER NOT NULL REFERENCES archivos_inventario(id) ON DELETE CASCADE,
    hash_sha256         TEXT NOT NULL,
    calculado_en        TEXT NOT NULL DEFAULT (datetime('now')),
    estado_verificacion TEXT NOT NULL DEFAULT 'OK'
);

CREATE TABLE IF NOT EXISTS app_settings (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ioc_lote ON indicadores_ioc(lote_id);
CREATE INDEX IF NOT EXISTS idx_ioc_tipo ON indicadores_ioc(tipo);
CREATE INDEX IF NOT EXISTS idx_alertas_lote ON eventos_alertas(lote_id);
CREATE INDEX IF NOT EXISTS idx_alertas_severidad ON eventos_alertas(nivel_severidad);
CREATE INDEX IF NOT EXISTS idx_archivos_lote ON archivos_inventario(lote_id);
"""


def _hash_password(password: str, salt: str) -> str:
    """Genera hash SHA-256 de contraseña con salt."""
    return hashlib.sha256(f"{salt}{password}{salt}".encode()).hexdigest()


def _generate_salt() -> str:
    """Genera salt aleatorio de 32 bytes."""
    return os.urandom(32).hex()


# ─── Gestor de Conexión ───────────────────────────────────────────────────────


class DatabaseManager:
    """Gestiona conexiones SQLite con soporte de contexto."""

    _instance: DatabaseManager | None = None

    def __init__(self, db_path: Path = config.DB_PATH):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @classmethod
    def get_instance(cls) -> DatabaseManager:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @contextmanager
    def get_connection(self):
        """Context manager que entrega conexión con row_factory."""
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Crea esquema y ejecuta seeder si la BD es nueva."""
        is_new = not self.db_path.exists() or self.db_path.stat().st_size == 0
        with self.get_connection() as conn:
            conn.executescript(SCHEMA_SQL)
        if is_new:
            self._seed_data()
        logger.info(f"Base de datos inicializada en: {self.db_path}")

    def _seed_data(self) -> None:
        """Inserta datos iniciales: roles y usuario administrador."""
        roles = [
            (Role.ADMIN.value, json.dumps({"scan": True, "export": True, "admin": True})),
            (Role.ANALYST.value, json.dumps({"scan": True, "export": True, "admin": False})),
            (Role.AUDITOR.value, json.dumps({"scan": False, "export": False, "admin": False})),
        ]
        with self.get_connection() as conn:
            conn.executemany("INSERT OR IGNORE INTO roles (nombre, permisos) VALUES (?, ?)", roles)
            # Obtener rol admin
            row = conn.execute(
                "SELECT id FROM roles WHERE nombre = ?", (Role.ADMIN.value,)
            ).fetchone()
            admin_role_id = row[0]

            # Usuario por defecto: 61035728 / 271714
            salt = _generate_salt()
            pwd_hash = _hash_password("271714", salt)
            conn.execute(
                """INSERT OR IGNORE INTO usuarios
                   (username, password_hash, salt, rol_id, activo)
                   VALUES (?, ?, ?, ?, 1)""",
                ("61035728", pwd_hash, salt, admin_role_id),
            )
            # Configuración de tema por defecto
            conn.execute("INSERT OR IGNORE INTO app_settings (key, value) VALUES ('theme', 'dark')")
        logger.info("Seeder ejecutado: usuario admin creado (61035728/271714)")


# Instancia global
db_manager = DatabaseManager.get_instance()
