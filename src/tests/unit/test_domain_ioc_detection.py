"""F2-01: entidades ``IoC`` y ``Detection``."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.common import Severity
from forensic_core.domain.detection import Detection
from forensic_core.domain.ioc import IoC, IoCType
from pydantic import ValidationError

pytestmark = pytest.mark.unit

START = datetime(2026, 1, 1, tzinfo=UTC)


def _ioc(**overrides: object) -> IoC:
    data: dict[str, object] = {
        "case_id": 1,
        "type": IoCType.IPV4,
        "value": "10.0.0.5",
        "value_norm": "10.0.0.5",
        "first_seen": START,
        "last_seen": START,
    }
    data.update(overrides)
    return IoC.model_validate(data)


def _detection(**overrides: object) -> Detection:
    data: dict[str, object] = {
        "rule_id": "builtin-ssh-bruteforce",
        "rule_kind": "builtin",
        "title": "Fuerza bruta SSH",
        "severity": Severity.HIGH,
        "confidence": 0.9,
        "dedup_key": "builtin-ssh-bruteforce:10.0.0.5",
    }
    data.update(overrides)
    return Detection.model_validate(data)


def test_ioc_defaults_and_window() -> None:
    ioc = _ioc()

    assert ioc.count == 1
    assert ioc.risk_score == 0
    assert ioc.confidence == 0.0
    assert ioc.sources == []
    assert ioc.first_seen.tzinfo is UTC


def test_ioc_window_cannot_be_inverted() -> None:
    with pytest.raises(ValidationError, match="last_seen"):
        _ioc(last_seen=START - timedelta(seconds=1))


@pytest.mark.parametrize("risk", [-1, 101])
def test_ioc_risk_bounds(risk: int) -> None:
    with pytest.raises(ValidationError):
        _ioc(risk_score=risk)


def test_ioc_confidence_bounds() -> None:
    with pytest.raises(ValidationError):
        _ioc(confidence=1.5)


def test_ioc_observe_expands_window_and_counts() -> None:
    ioc = _ioc()
    later = START + timedelta(minutes=5)

    ioc.observe(later)

    assert ioc.count == 2
    assert ioc.last_seen == later
    assert ioc.first_seen == START


def test_ioc_extra_forbidden() -> None:
    with pytest.raises(ValidationError):
        _ioc(unknown="x")


def test_detection_defaults() -> None:
    detection = _detection()

    assert detection.description == ""
    assert detection.technique_ids == []
    assert detection.event_ids == []
    assert detection.evidence == {}


def test_detection_rule_kind_is_strict() -> None:
    with pytest.raises(ValidationError):
        _detection(rule_kind="unknown")


def test_detection_confidence_and_required_fields() -> None:
    with pytest.raises(ValidationError):
        _detection(confidence=-0.1)
    with pytest.raises(ValidationError):
        _detection(rule_id="")
    with pytest.raises(ValidationError):
        _detection(dedup_key="")
