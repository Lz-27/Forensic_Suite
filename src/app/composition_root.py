"""Composition root del adaptador de escritorio.

No importa PyQt6: solo ensambla el contenedor del núcleo con los repositorios
legados que aún usa la UI. En F2 los servicios se moverán a ``forensic_core``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from forensic_core.composition_root import CoreContainer, build_core_container
from forensic_core.config import Settings


@dataclass(slots=True)
class DesktopContainer:
    """Dependencias de la aplicación de escritorio."""

    core: CoreContainer
    legacy_database: Any
    user_repository: Any
    audit_repository: Any


def build_desktop_container(
    settings: Settings | None = None,
    *,
    configure_logs: bool = True,
) -> DesktopContainer:
    """Construye el contenedor de escritorio con inyección explícita."""

    from app.repositories.database import db_manager
    from app.repositories.user_repository import AuditRepository, UserRepository

    core = build_core_container(settings, configure_logs=configure_logs)
    return DesktopContainer(
        core=core,
        legacy_database=db_manager,
        user_repository=UserRepository(),
        audit_repository=AuditRepository(),
    )
