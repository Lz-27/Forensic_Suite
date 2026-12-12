"""Puertos de detección (F2-03).

Genéricos sobre el evento, el hallazgo y el estado de la regla para que el
núcleo de puertos permanezca independiente del dominio concreto.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Protocol, TypeVar, runtime_checkable

__all__ = ["Detector", "StatefulDetector"]

E = TypeVar("E", contravariant=True)
D = TypeVar("D", covariant=True)
S = TypeVar("S", contravariant=True)


@runtime_checkable
class Detector(Protocol[E, D]):
    """Regla sin estado que evalúa un evento de forma aislada."""

    rule_id: str

    def evaluate(self, event: E) -> Sequence[D]: ...


@runtime_checkable
class StatefulDetector(Protocol[E, D, S]):
    """Regla con estado (correlación, ventanas temporales)."""

    def on_event(self, event: E, state: S) -> Sequence[D]: ...

    def on_watermark(self, ts: datetime, state: S) -> Sequence[D]: ...
