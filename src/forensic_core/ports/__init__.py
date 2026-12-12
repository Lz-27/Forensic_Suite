"""Puertos (Protocols) del núcleo. Sin dependencias de infraestructura."""

from forensic_core.ports.clock import Clock, SystemClock
from forensic_core.ports.detection import Detector, StatefulDetector
from forensic_core.ports.parsing import ParseContext, Parser, RawEvent
from forensic_core.ports.repository import Repository

__all__ = [
    "Clock",
    "Detector",
    "ParseContext",
    "Parser",
    "RawEvent",
    "Repository",
    "StatefulDetector",
    "SystemClock",
]
