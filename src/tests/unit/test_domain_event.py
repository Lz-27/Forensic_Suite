"""F2-01: entidad ``Event`` y enums comunes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from forensic_core.domain.common import Outcome, Severity, SourceType
from forensic_core.domain.event import Event
from pydantic import ValidationError

pytestmark = pytest.mark.unit


def _event(**overrides: object) -> Event:
    data: dict[str, object] = {
        "case_id": 1,
        "batch_id": 2,
        "source_type": SourceType.SYSLOG,
        "parser": "syslog",
        "message": "login ok",
        "raw": "<13>Jan 1 host sshd: login ok",
    }
    data.update(overrides)
    return Event.model_validate(data)


def test_defaults_and_serialization() -> None:
    event = _event()

    assert event.outcome is Outcome.UNKNOWN
    assert event.severity is Severity.LOW
    assert event.fields == {}
    assert event.rule_ids == []
    assert event.has_timestamp is False
    assert event.ingested_at.tzinfo is UTC
    dumped = event.model_dump(mode="json")
    assert dumped["source_type"] == "syslog"


def test_timestamps_are_normalized_to_utc() -> None:
    naive = datetime(2026, 1, 1, 12, 0, 0)
    aware = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=2)))

    assert _event(ts_utc=naive).ts_utc == naive.replace(tzinfo=UTC)
    assert _event(ts_utc=aware).ts_utc == aware.astimezone(UTC)
    assert _event(ts_utc=naive).has_timestamp is True


@pytest.mark.parametrize("address", ["10.0.0.5", "192.168.1.1", "2001:db8::1"])
def test_ip_addresses_are_parsed_and_classified_by_type(address: str) -> None:
    event = _event(src_ip=address)

    assert event.src_ip is not None
    assert str(event.src_ip) == address
    if ":" in address:
        assert event.src_ip.version == 6
    else:
        assert event.src_ip.version == 4


def test_invalid_ip_and_port_ranges_are_rejected() -> None:
    with pytest.raises(ValidationError):
        _event(src_ip="999.1.1.1")
    with pytest.raises(ValidationError):
        _event(src_port=70000)
    with pytest.raises(ValidationError):
        _event(dst_port=-1)


def test_extra_fields_are_forbidden() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        _event(unexpected="x")


def test_required_business_keys() -> None:
    with pytest.raises(ValidationError):
        Event.model_validate(
            {
                "case_id": 0,
                "batch_id": 1,
                "source_type": "syslog",
                "parser": "x",
                "message": "m",
                "raw": "r",
            }
        )
    with pytest.raises(ValidationError):
        Event.model_validate(
            {
                "case_id": 1,
                "batch_id": 1,
                "source_type": "syslog",
                "parser": "",
                "message": "m",
                "raw": "r",
            }
        )


def test_severity_ordering() -> None:
    assert Severity.CRITICAL.weight > Severity.HIGH.weight > Severity.MEDIUM.weight
    assert Severity.INFO.weight == 0
    assert Severity(Severity.HIGH.value) is Severity.HIGH
