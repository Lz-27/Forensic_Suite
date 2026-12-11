"""Cancelación cooperativa y reporte de progreso con throttling (F1-10).

Contrato único para CLI, API y escritorio:

* ``CancellationToken`` es un testigo thread-safe que los workers consultan en
  cada iteración. Cancelar es idempotente y nunca interrumpe un hilo por la
  fuerza: el trabajo termina en el siguiente *checkpoint*.
* ``ProgressReporter`` traduce avances a ``ProgressEvent`` del bus, pero emite
  como máximo una vez cada ``interval_seconds`` (100 ms por defecto). El primer
  avance, el último y los eventos forzados siempre se publican, de modo que una
  operación larga no inunda la UI ni pierde su estado final.

El throttling usa un reloj monótono inyectable, por lo que los tests son
deterministas y no dependen de ``time.sleep``.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator
from types import TracebackType
from typing import Self, TypeVar

from forensic_core.observability.events import (
    EventBus,
    OperationCompleted,
    OperationFailed,
    OperationStarted,
    ProgressEvent,
)

__all__ = [
    "CancellationToken",
    "OperationCancelled",
    "ProgressReporter",
    "iter_with_progress",
]

T = TypeVar("T")

DEFAULT_INTERVAL_SECONDS = 0.1


class OperationCancelled(Exception):
    """Se lanza en un *checkpoint* tras una cancelación cooperativa."""

    def __init__(self, reason: str = "") -> None:
        self.reason = reason
        super().__init__(reason or "Operación cancelada por el usuario.")


class CancellationToken:
    """Testigo de cancelación thread-safe e idempotente."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason = ""

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason

    def cancel(self, reason: str = "") -> None:
        """Marca la operación como cancelada; llamarlo dos veces es inocuo."""

        with self._lock:
            if self._event.is_set():
                return
            self._reason = reason
        self._event.set()

    def check(self) -> None:
        """Lanza :class:`OperationCancelled` si ya se solicitó cancelar."""

        if self._event.is_set():
            raise OperationCancelled(self.reason)

    def raise_if_cancelled(self) -> None:
        """Alias explícito de :meth:`check` para puntos de control."""

        self.check()

    def wait(self, timeout: float | None = None) -> bool:
        """Bloquea hasta la cancelación o el timeout; devuelve si se canceló."""

        return self._event.wait(timeout)

    def reset(self) -> None:
        """Reutiliza el testigo (solo para workers que atienden varias tareas)."""

        with self._lock:
            self._reason = ""
        self._event.clear()


Monotonic = Callable[[], float]


class ProgressReporter:
    """Publica progreso acotado por intervalo y respeta la cancelación."""

    def __init__(
        self,
        bus: EventBus,
        *,
        operation: str,
        total: int = 0,
        token: CancellationToken | None = None,
        interval_seconds: float = DEFAULT_INTERVAL_SECONDS,
        monotonic: Monotonic | None = None,
    ) -> None:
        if interval_seconds < 0:
            raise ValueError("interval_seconds no puede ser negativo.")
        if total < 0:
            raise ValueError("total no puede ser negativo.")
        self._bus = bus
        self.operation = operation
        self.total = total
        self.token = token or CancellationToken()
        self.interval_seconds = interval_seconds
        self._monotonic = monotonic or time.monotonic
        self._lock = threading.Lock()
        self._current = 0
        self._started_at = self._monotonic()
        self._last_emit_at: float | None = None
        self._last_emitted_current: int | None = None
        self._emitted = False
        self._message = ""
        self._finished = False

    # -- estado ---------------------------------------------------------
    @property
    def current(self) -> int:
        with self._lock:
            return self._current

    @property
    def elapsed_seconds(self) -> float:
        return max(0.0, self._monotonic() - self._started_at)

    @property
    def finished(self) -> bool:
        return self._finished

    # -- ciclo de vida --------------------------------------------------
    def start(self, message: str = "") -> int:
        """Publica ``OperationStarted``."""

        return self._bus.publish(
            OperationStarted(operation=self.operation, total=self.total, message=message)
        )

    def update(
        self,
        current: int | None = None,
        *,
        delta: int = 1,
        message: str = "",
        force: bool = False,
    ) -> bool:
        """Registra avance y emite si toca; devuelve si se publicó el evento."""

        with self._lock:
            if self._finished:
                return False
            if current is None:
                self._current += delta
            else:
                self._current = current
            if self.total and self._current > self.total:
                self._current = self.total
            self._message = message or self._message
            if not self._should_emit(force):
                return False
            return self._emit_locked()

    def advance(self, delta: int = 1, *, message: str = "", force: bool = False) -> bool:
        """Atajo de ``update(delta=...)``."""

        return self.update(delta=delta, message=message, force=force)

    def checkpoint(self, current: int | None = None, *, message: str = "") -> None:
        """Comprueba cancelación y avanza; el punto de control de los workers."""

        self.token.check()
        self.update(current, message=message)

    def flush(self) -> bool:
        """Fuerza la publicación del último estado si cambió desde el último evento."""

        with self._lock:
            if self._finished or self._last_emitted_current == self._current:
                return False
            return self._emit_locked()

    def completed(self, result: object | None = None, message: str = "") -> int:
        """Publica ``OperationCompleted`` con el tiempo transcurrido."""

        with self._lock:
            if self._finished:
                return 0
            if (self._emitted or self._current > 0) and self._last_emitted_current != self._current:
                self._emit_locked()
            self._finished = True
            elapsed = max(0.0, self._monotonic() - self._started_at)
        return self._bus.publish(
            OperationCompleted(
                operation=self.operation,
                elapsed_seconds=round(elapsed, 6),
                result=result,
                message=message,
            )
        )

    def failed(self, error: BaseException, message: str = "") -> int:
        """Publica ``OperationFailed``; una cancelación se distingue por tipo."""

        with self._lock:
            if self._finished:
                return 0
            self._finished = True
            elapsed = max(0.0, self._monotonic() - self._started_at)
        return self._bus.publish(
            OperationFailed(
                operation=self.operation,
                error=str(error),
                error_type=type(error).__name__,
                message=message or f"Operación fallida tras {elapsed:.1f} s.",
            )
        )

    # -- contexto -------------------------------------------------------
    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if exc is None:
            self.completed()
        else:
            self.failed(exc)
        return None

    # -- interno --------------------------------------------------------
    def _should_emit(self, force: bool) -> bool:
        if force:
            return True
        if not self._emitted:
            return True
        if self.interval_seconds <= 0:
            return True
        if self._last_emit_at is None:  # pragma: no cover - cubierto por _emitted
            return True
        if self._monotonic() - self._last_emit_at >= self.interval_seconds:
            return True
        return bool(self.total) and self._current >= self.total

    def _emit_locked(self) -> bool:
        self._bus.publish(
            ProgressEvent(
                operation=self.operation,
                current=self._current,
                total=self.total,
                message=self._message,
            )
        )
        self._last_emit_at = self._monotonic()
        self._last_emitted_current = self._current
        self._emitted = True
        return True


def iter_with_progress(
    items: Iterable[T],
    reporter: ProgressReporter,
    *,
    total: int | None = None,
) -> Iterator[T]:
    """Itera comprobando cancelación y reportando avance por elemento."""

    if total is not None and reporter.total != total:
        reporter.total = total
    for item in items:
        reporter.checkpoint()
        yield item
        reporter.advance()
