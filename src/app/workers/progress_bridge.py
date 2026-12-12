"""Adaptador Qt del bus de eventos (F2-08).

El núcleo publica ``OperationStarted``/``ProgressEvent``/``OperationCompleted``/
``OperationFailed`` sin conocer Qt. Este ``QObject`` se suscribe al bus y
traduce cada evento a una señal Qt, de modo que la UI puede seguir usando
señales tipadas y el pipeline headless se prueba sin ``QApplication``.
"""

from __future__ import annotations

import contextlib

from forensic_core.observability.events import (
    CoreEvent,
    EventBus,
    OperationCompleted,
    OperationFailed,
    OperationStarted,
    ProgressEvent,
)
from PyQt6.QtCore import QObject, pyqtSignal

__all__ = ["ProgressSignalBridge"]


class ProgressSignalBridge(QObject):
    """Traduce eventos del ``EventBus`` a señales Qt."""

    operationStarted = pyqtSignal(str, int, str)
    progressChanged = pyqtSignal(int, int, str)
    operationCompleted = pyqtSignal(str, object, str)
    operationFailed = pyqtSignal(str, str, str)
    eventReceived = pyqtSignal(object)

    def __init__(self, bus: EventBus, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._bus = bus
        self._unsubscribe = bus.subscribe_all(self._on_event)

    def _on_event(self, event: CoreEvent) -> None:
        self.eventReceived.emit(event)
        if isinstance(event, OperationStarted):
            self.operationStarted.emit(event.operation, event.total, event.message)
        elif isinstance(event, ProgressEvent):
            self.progressChanged.emit(event.current, event.total, event.message)
        elif isinstance(event, OperationCompleted):
            self.operationCompleted.emit(event.operation, event.result, event.message)
        elif isinstance(event, OperationFailed):
            self.operationFailed.emit(event.operation, event.error, event.message)

    def close(self) -> None:
        """Cancela la suscripción al bus; es idempotente."""

        self._unsubscribe()

    def __del__(self) -> None:
        # El colector puede ejecutarse tras cerrar el bus; se ignora.
        with contextlib.suppress(Exception):  # pragma: no cover - cierre defensivo
            self._unsubscribe()
