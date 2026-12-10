"""Reloj inyectable para correlación, auditoría y pruebas deterministas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    """Contrato mínimo de reloj."""

    def now(self) -> datetime:
        """Instante actual con zona horaria."""

    def utc_now(self) -> datetime:
        """Instante actual normalizado a UTC."""


class SystemClock:
    """Implementación basada en el reloj del sistema."""

    def now(self) -> datetime:
        return datetime.now(tz=UTC)

    def utc_now(self) -> datetime:
        return datetime.now(tz=UTC)
