"""F2-06: caso de uso de detección."""

from __future__ import annotations

import pytest
from forensic_core.application.use_cases.detect import DetectEventsUseCase, DetectionBatch
from forensic_core.domain.common import Severity, SourceType
from forensic_core.domain.detection import Detection
from forensic_core.domain.event import Event

pytestmark = pytest.mark.unit


def _event(index: int) -> Event:
    return Event(
        id=index,
        case_id=1,
        batch_id=1,
        source_type=SourceType.SYSLOG,
        parser="syslog",
        message=f"event {index}",
        raw=f"raw {index}",
    )


def _detection(dedup: str, severity: Severity = Severity.HIGH) -> Detection:
    return Detection(
        rule_id="builtin-ssh",
        rule_kind="builtin",
        title="Fuerza bruta",
        severity=severity,
        confidence=0.9,
        dedup_key=dedup,
    )


class _Detector:
    def __init__(self, rule_id: str, mapping: dict[int, list[Detection]]) -> None:
        self.rule_id = rule_id
        self._mapping = mapping

    def evaluate(self, event: Event) -> list[Detection]:
        return self._mapping.get(event.id or 0, [])


def test_detects_and_deduplicates_across_events() -> None:
    detector = _Detector(
        "builtin-ssh",
        {
            1: [_detection("ssh:1")],
            2: [_detection("ssh:1"), _detection("ssh:2")],
        },
    )
    use_case = DetectEventsUseCase([detector])

    batch = use_case.execute([_event(1), _event(2)])

    assert [detection.dedup_key for detection in batch.detections] == ["ssh:1", "ssh:2"]
    assert batch.duplicates == 1


def test_multiple_detectors_are_all_evaluated() -> None:
    first = _Detector("r1", {1: [_detection("a")]})
    second = _Detector("r2", {1: [_detection("b")]})

    batch = DetectEventsUseCase([first, second]).execute([_event(1)])

    assert {detection.dedup_key for detection in batch.detections} == {"a", "b"}
    assert batch.duplicates == 0


def test_no_events_returns_empty_batch() -> None:
    batch = DetectEventsUseCase([]).execute([])

    assert batch == DetectionBatch()
    assert batch.detections == ()
