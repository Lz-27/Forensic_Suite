"""Bus de eventos síncrono, tipado y thread-safe.

La UI, la CLI y la API comparten el mismo contrato de progreso/operación. Los
handlers nunca pueden tumbar al publicador: sus excepciones se registran y se
aíslan.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TypeVar

E = TypeVar("E", bound="CoreEvent")
EventHandler = Callable[[E], None]
Unsubscribe = Callable[[], None]

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CoreEvent:
    """Evento base del núcleo."""

    occurred_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


@dataclass(frozen=True, slots=True)
class OperationStarted(CoreEvent):
    operation: str = ""
    total: int = 0
    message: str = ""


@dataclass(frozen=True, slots=True)
class ProgressEvent(CoreEvent):
    operation: str = ""
    current: int = 0
    total: int = 0
    message: str = ""

    @property
    def percent(self) -> float:
        """Porcentaje 0-100 seguro incluso con total desconocido."""

        if self.total <= 0:
            return 0.0
        return min(100.0, max(0.0, self.current * 100.0 / self.total))


@dataclass(frozen=True, slots=True)
class OperationCompleted(CoreEvent):
    operation: str = ""
    elapsed_seconds: float = 0.0
    result: Any = None
    message: str = ""


@dataclass(frozen=True, slots=True)
class OperationFailed(CoreEvent):
    operation: str = ""
    error: str = ""
    error_type: str = ""
    message: str = ""


class EventBus:
    """Publicador/suscriptor síncrono con aislamiento de fallos."""

    def __init__(self) -> None:
        self._handlers: dict[type[CoreEvent], list[EventHandler[Any]]] = defaultdict(list)
        self._lock = threading.RLock()

    def subscribe(self, event_type: type[E], handler: EventHandler[E]) -> Unsubscribe:
        """Registra un handler y devuelve la función para desuscribirse."""

        with self._lock:
            self._handlers[event_type].append(handler)

        def unsubscribe() -> None:
            with self._lock:
                handlers = self._handlers.get(event_type, [])
                if handler in handlers:
                    handlers.remove(handler)
                if not handlers:
                    self._handlers.pop(event_type, None)

        return unsubscribe

    def subscribe_all(self, handler: EventHandler[CoreEvent]) -> Unsubscribe:
        """Suscribe un handler a todos los eventos (útil para telemetría)."""

        return self.subscribe(CoreEvent, handler)

    def publish(self, event: CoreEvent) -> int:
        """Publica un evento y devuelve cuántos handlers lo recibieron."""

        with self._lock:
            specific = list(self._handlers.get(type(event), ()))
            generic = list(self._handlers.get(CoreEvent, ()))

        delivered = 0
        for handler in (*specific, *generic):
            try:
                handler(event)
                delivered += 1
            except Exception:
                _LOGGER.exception("Handler de eventos falló para %s", type(event).__name__)
        return delivered

    def publish_many(self, events: list[CoreEvent]) -> int:
        return sum(self.publish(event) for event in events)

    def handler_count(self, event_type: type[CoreEvent] | None = None) -> int:
        with self._lock:
            if event_type is None:
                return sum(len(handlers) for handlers in self._handlers.values())
            return len(self._handlers.get(event_type, ()))

    def clear(self) -> None:
        """Elimina todas las suscripciones (útil en tests y apagado)."""

        with self._lock:
            self._handlers.clear()
