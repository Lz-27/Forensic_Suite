"""F2-01: entidades ``Alert`` y ``Finding``."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.alert import Alert, AlertStatus
from forensic_core.domain.common import Severity
from forensic_core.domain.finding import Finding, FindingStatus
from pydantic import ValidationError

pytestmark = pytest.mark.unit

CREATED = datetime(2026, 1, 1, tzinfo=UTC)


def _alert(**overrides: object) -> Alert:
    data: dict[str, object] = {
        "case_id": 1,
        "rule_id": "builtin-ssh-bruteforce",
        "severity": Severity.HIGH,
        "title": "Fuerza bruta SSH",
        "dedup_key": "ssh:10.0.0.5",
        "created_at": CREATED,
        "updated_at": CREATED,
    }
    data.update(overrides)
    return Alert.model_validate(data)


def test_alert_defaults_and_open_state() -> None:
    alert = _alert()

    assert alert.status is AlertStatus.NEW
    assert alert.is_open is True
    assert alert.risk_score == 0
    assert alert.technique_ids == []


def test_alert_transition_updates_timestamp() -> None:
    alert = _alert()
    moment = CREATED + timedelta(minutes=10)

    alert.transition(AlertStatus.RESOLVED, at=moment)

    assert alert.status is AlertStatus.RESOLVED
    assert alert.updated_at == moment
    assert alert.is_open is False


def test_alert_updated_cannot_precede_created() -> None:
    with pytest.raises(ValidationError, match="updated_at"):
        _alert(updated_at=CREATED - timedelta(seconds=1))


@pytest.mark.parametrize("score", [-1, 101])
def test_alert_risk_bounds(score: int) -> None:
    with pytest.raises(ValidationError):
        _alert(risk_score=score)


def test_alert_extra_forbidden() -> None:
    with pytest.raises(ValidationError):
        _alert(channel="email")


def _finding(**overrides: object) -> Finding:
    data: dict[str, object] = {
        "case_id": 1,
        "category": "authentication",
        "title": "Contraseñas sin MFA",
        "severity": Severity.MEDIUM,
        "created_at": CREATED,
    }
    data.update(overrides)
    return Finding.model_validate(data)


def test_finding_defaults() -> None:
    finding = _finding()

    assert finding.status is FindingStatus.OPEN
    assert finding.created_at.tzinfo is UTC
    assert finding.control_ref is None


def test_finding_requires_title_and_category() -> None:
    with pytest.raises(ValidationError):
        _finding(title="")
    with pytest.raises(ValidationError):
        _finding(category="")
