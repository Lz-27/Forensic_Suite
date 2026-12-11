"""
Forensic Suite SOC — Repositorios: Usuario y Auditoría
========================================================
"""

from __future__ import annotations

import json
from datetime import datetime

from forensic_core.security.passwords import (
    PasswordAlgorithm,
    hash_password,
    identify_algorithm,
    needs_rehash,
    verify_legacy,
    verify_password,
)

from app.core.constants import Role
from app.core.logger import get_logger
from app.models.user import UserModel
from app.repositories.database import db_manager

logger = get_logger("repositories.user")


def verify_stored_password(password: str, password_hash: str, salt: str) -> tuple[bool, bool]:
    """Verifica un hash Argon2id/bcrypt y, si no, el legado SHA-256.

    Devuelve ``(válida, requiere_rehash)``. Un hash legado correcto siempre
    requiere rehash para dejar de depender del esquema v1. Un hash corrupto o
    desconocido nunca lanza: se considera inválido.
    """

    try:
        result = verify_password(password, password_hash)
    except ValueError:
        result = None
    if result is not None and result.valid:
        return True, result.needs_rehash
    if (
        salt
        and identify_algorithm(password_hash) is PasswordAlgorithm.UNKNOWN
        and verify_legacy(password, salt, password_hash)
    ):
        return True, True
    return False, False


def needs_password_rehash(password_hash: str) -> bool:
    """Indica si el hash almacenado todavía no es Argon2id."""

    return identify_algorithm(password_hash) is not PasswordAlgorithm.ARGON2ID or needs_rehash(
        password_hash
    )


class UserRepository:
    """CRUD de usuarios y autenticación."""

    def find_by_username(self, username: str) -> UserModel | None:
        """Busca un usuario activo por username."""
        with db_manager.get_connection() as conn:
            row = conn.execute(
                """SELECT u.id, u.username, u.password_hash, u.salt,
                          r.nombre as rol, u.activo, u.creado_en
                   FROM usuarios u JOIN roles r ON u.rol_id = r.id
                   WHERE u.username = ? AND u.activo = 1""",
                (username,),
            ).fetchone()
            if not row:
                return None
            return UserModel(
                id=row["id"],
                username=row["username"],
                password_hash=row["password_hash"],
                salt=row["salt"],
                role=Role(row["rol"]),
                active=bool(row["activo"]),
                created_at=datetime.fromisoformat(row["creado_en"]),
            )

    def verify_password(self, user: UserModel, password: str) -> bool:
        """Verifica si la contraseña coincide con el hash almacenado."""
        valid, _ = verify_stored_password(password, user.password_hash, user.salt)
        return valid

    def authenticate(self, username: str, password: str) -> UserModel | None:
        """Autentica y retorna usuario o None si falla.

        Si la contraseña es correcta pero el hash es legado (o está obsoleto),
        se reescribe con Argon2id sin intervención del usuario.
        """
        user = self.find_by_username(username)
        if user is None:
            return None
        valid, rehash = verify_stored_password(password, user.password_hash, user.salt)
        if not valid:
            return None
        if rehash:
            try:
                new_hash = hash_password(password)
            except ValueError:
                logger.warning("No se pudo rehashear la contrasena del usuario %s", user.username)
            else:
                self.update_password_hash(user.id, new_hash)
                user.password_hash = new_hash
                user.salt = ""
                logger.info("Hash de contrasena actualizado a Argon2id: %s", user.username)
        return user

    def update_password_hash(self, user_id: int, password_hash: str, salt: str = "") -> None:
        """Persiste un hash autocontenido; ``salt`` se vacía para Argon2id/bcrypt."""
        with db_manager.get_connection() as conn:
            conn.execute(
                "UPDATE usuarios SET password_hash = ?, salt = ? WHERE id = ?",
                (password_hash, salt, user_id),
            )

    def get_all(self) -> list[UserModel]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                """SELECT u.id, u.username, u.password_hash, u.salt,
                          r.nombre as rol, u.activo, u.creado_en
                   FROM usuarios u JOIN roles r ON u.rol_id = r.id"""
            ).fetchall()
            return [
                UserModel(
                    id=r["id"],
                    username=r["username"],
                    password_hash=r["password_hash"],
                    salt=r["salt"],
                    role=Role(r["rol"]),
                    active=bool(r["activo"]),
                    created_at=datetime.fromisoformat(r["creado_en"]),
                )
                for r in rows
            ]


class AuditRepository:
    """CRUD de auditoría de sesiones."""

    def create_session(self, user_id: int) -> int:
        """Registra inicio de sesión, retorna el ID del registro."""
        import socket

        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "127.0.0.1"
        with db_manager.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO auditoria_sesiones (usuario_id, inicio_sesion, ip_maquina, acciones)
                   VALUES (?, ?, ?, '[]')""",
                (user_id, datetime.now().isoformat(), ip),
            )
            return cur.lastrowid

    def close_session(self, session_record_id: int, actions: list[str]) -> None:
        """Registra cierre de sesión y acciones realizadas."""
        with db_manager.get_connection() as conn:
            conn.execute(
                """UPDATE auditoria_sesiones
                   SET fin_sesion = ?, acciones = ?
                   WHERE id = ?""",
                (datetime.now().isoformat(), json.dumps(actions), session_record_id),
            )

    def get_recent(self, limit: int = 50) -> list[dict]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                """SELECT a.id, u.username, a.inicio_sesion, a.fin_sesion,
                          a.ip_maquina, a.acciones
                   FROM auditoria_sesiones a JOIN usuarios u ON a.usuario_id = u.id
                   ORDER BY a.inicio_sesion DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]


class AppSettingsRepository:
    """Gestión de configuración persistente de la app."""

    def get(self, key: str, default: str = "") -> str:
        with db_manager.get_connection() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set(self, key: str, value: str) -> None:
        with db_manager.get_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)", (key, value)
            )
