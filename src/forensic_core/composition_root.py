"""Composition root del núcleo headless.

Ensambla configuración, persistencia, bus de eventos y reloj. Los adaptadores
(desktop, CLI, API) reutilizan este contenedor y añaden sus propias
implementaciones concretas.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from forensic_core.config import Settings, load_settings
from forensic_core.observability.events import EventBus
from forensic_core.observability.logging import configure_logging, get_logger
from forensic_core.ports.clock import Clock, SystemClock
from forensic_core.storage.connection import Database


@dataclass(slots=True)
class CoreContainer:
    """Dependencias compartidas por todos los modos de ejecución."""

    settings: Settings
    database: Database
    event_bus: EventBus
    clock: Clock = field(default_factory=SystemClock)

    @classmethod
    def build(
        cls,
        settings: Settings | None = None,
        *,
        configure_logs: bool = True,
    ) -> CoreContainer:
        resolved = settings or load_settings()
        resolved.ensure_directories()
        if configure_logs:
            configure_logging(
                resolved.observability,
                log_dir=resolved.resolved_log_dir,
            )
        database = Database(
            resolved.resolved_db_path,
            journal_mode=resolved.storage.journal_mode,
            synchronous=resolved.storage.synchronous,
            busy_timeout_ms=resolved.storage.busy_timeout_ms,
            cache_size_kb=resolved.storage.cache_size_kb,
        )
        container = cls(
            settings=resolved,
            database=database,
            event_bus=EventBus(),
            clock=SystemClock(),
        )
        get_logger("forensic_core.composition").info(
            "Núcleo inicializado",
            extra={
                "profile": resolved.profile.value,
                "db_path": str(resolved.resolved_db_path),
            },
        )
        return container

    def close(self) -> None:
        """Libera suscripciones; las conexiones se abren por operación."""

        self.event_bus.clear()

    def __enter__(self) -> CoreContainer:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def build_core_container(
    settings: Settings | None = None,
    *,
    configure_logs: bool = True,
) -> CoreContainer:
    return CoreContainer.build(settings, configure_logs=configure_logs)
