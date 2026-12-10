"""
Forensic Suite SOC — Modelos de Datos
=======================================
Dataclasses y modelos Pydantic para el dominio de negocio.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from app.core.constants import Role


@dataclass
class UserModel:
    """Modelo de usuario del sistema."""

    id: int
    username: str
    password_hash: str
    salt: str
    role: Role
    active: bool
    created_at: datetime

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username} role={self.role}>"


@dataclass
class SessionModel:
    """Sesión activa en memoria."""

    user_id: int
    username: str
    role: Role
    login_time: datetime = field(default_factory=datetime.now)
    session_id: str = field(default="")

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    @property
    def can_scan(self) -> bool:
        return self.role in (Role.ADMIN, Role.ANALYST)

    @property
    def can_export(self) -> bool:
        return self.role in (Role.ADMIN, Role.ANALYST)


@dataclass
class AuditLogModel:
    """Registro de auditoría de sesión."""

    id: int
    user_id: int
    login_time: datetime
    logout_time: datetime | None
    machine_ip: str
    actions: list[str] = field(default_factory=list)
