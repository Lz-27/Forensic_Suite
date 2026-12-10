"""Puertos (Protocols) del núcleo. Sin dependencias de infraestructura."""

from forensic_core.ports.clock import Clock, SystemClock

__all__ = ["Clock", "SystemClock"]
