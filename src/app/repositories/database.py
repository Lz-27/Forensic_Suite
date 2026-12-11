"""
Forensic Suite SOC — Base de Datos: Inicialización, Migraciones y Seeder
==========================================================================
Gestiona la creación de tablas SQLite, migraciones y datos iniciales.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app.core.config import config
from app.core.constants import Role
from app.core.logger import get_logger

logger = get_logger("database")

#: Usuario de bootstrap creado una sola vez en una base nueva. La contraseña
#: nunca es fija: se toma de ``FORENSIC_BOOTSTRAP_ADMIN_PASSWORD`` o se genera
#: aleatoria y se muestra una única vez en el log de inicialización.
BOOTSTRAP_USERNAME = "admin"
BOOTSTRAP_PASSWORD_ENV = "FORENSIC_BOOTSTRAP_ADMIN_PASSWORD"  # nosec B105
BOOTSTRAP_MIN_LENGTH = 12


def bootstrap_admin_password() -> str:
    """Devuelve la contraseña de bootstrap sin credenciales por defecto.

    Prioriza la variable de entorno (útil en despliegues automatizados) y, si
    no existe, genera una contraseña temporal fuerte. Un valor demasiado corto
    se rechaza para no reintroducir credenciales débiles.
    """

    provided = os.environ.get(BOOTSTRAP_PASSWORD_ENV, "").strip()
    if provided:
        if len(provided) < BOOTSTRAP_MIN_LENGTH:
            raise ValueError(
                f"{BOOTSTRAP_PASSWORD_ENV} debe tener al menos {BOOTSTRAP_MIN_LENGTH} caracteres."
            )
        return provided
    from forensic_core.security.passwords import generate_temporary_password

    return generate_temporary_password(20)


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
        """Crea roles, tema inicial y un único admin de bootstrap.

        No existen credenciales por defecto: la contraseña se genera aleatoria
        o se inyecta por entorno y solo se muestra una vez.
        """

        roles = [
            (Role.ADMIN.value, json.dumps({"scan": True, "export": True, "admin": True})),
            (Role.ANALYST.value, json.dumps({"scan": True, "export": True, "admin": False})),
            (Role.AUDITOR.value, json.dumps({"scan": False, "export": False, "admin": False})),
        ]
        from forensic_core.security.passwords import hash_password

        password = bootstrap_admin_password()
        with self.get_connection() as conn:
            conn.executemany("INSERT OR IGNORE INTO roles (nombre, permisos) VALUES (?, ?)", roles)
            row = conn.execute(
                "SELECT id FROM roles WHERE nombre = ?", (Role.ADMIN.value,)
            ).fetchone()
            admin_role_id = row[0]

            # Hash autocontenido (Argon2id); ``salt`` queda vacío por compatibilidad.
            conn.execute(
                """INSERT OR IGNORE INTO usuarios
                   (username, password_hash, salt, rol_id, activo)
                   VALUES (?, ?, '', ?, 1)""",
                (BOOTSTRAP_USERNAME, hash_password(password), admin_role_id),
            )
            conn.execute("INSERT OR IGNORE INTO app_settings (key, value) VALUES ('theme', 'dark')")
        logger.warning(
            "Bootstrap creado: usuario=%s contrasena_temporal=%s "
            "(cambiala tras el primer inicio de sesion)",
            BOOTSTRAP_USERNAME,
            password,
        )


# Instancia global
db_manager = DatabaseManager.get_instance()
