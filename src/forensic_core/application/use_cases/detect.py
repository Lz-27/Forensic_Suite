"""Caso de uso de detección: ejecutar reglas y deduplicar hallazgos (F2-06)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from forensic_core.domain.detection import Detection
from forensic_core.domain.event import Event
from forensic_core.ports.detection import Detector

__all__ = ["DetectEventsUseCase", "DetectionBatch"]


@dataclass(frozen=True, slots=True)
class DetectionBatch:
    """Hallazgos únicos producidos por una pasada de detección."""

    detections: tuple[Detection, ...] = field(default_factory=tuple)
    duplicates: int = 0


class DetectEventsUseCase:
    """Aplica cada detector a cada evento y deduplica por ``dedup_key``."""

    def __init__(self, detectors: Sequence[Detector[Event, Detection]]) -> None:
        self._detectors = tuple(detectors)

    def execute(self, events: Iterable[Event]) -> DetectionBatch:
        seen: set[str] = set()
        detections: list[Detection] = []
        duplicates = 0
        for event in events:
            for detector in self._detectors:
                for detection in detector.evaluate(event):
                    if detection.dedup_key in seen:
                        duplicates += 1
                        continue
                    seen.add(detection.dedup_key)
                    detections.append(detection)
        return DetectionBatch(detections=tuple(detections), duplicates=duplicates)
