"""F2-02: normalizador de ``RawEvent`` a ``Event`` canónico."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta, timezone

import pytest
from forensic_core.domain.common import Outcome, Severity, SourceType
from forensic_core.domain.event import Event
from forensic_core.ingestion.normalizer import EventNormalizer, parse_timestamp
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.unit

INGESTED = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


class _FixedClock:
    def now(self) -> datetime:
        return INGESTED

    def utc_now(self) -> datetime:
        return INGESTED


def _ctx(**overrides: object) -> ParseContext:
    data: dict[str, object] = {
        "case_id": 1,
        "batch_id": 2,
        "evidence_id": 3,
        "source_type": "syslog",
    }
    data.update(overrides)
    return ParseContext(**data)  # type: ignore[arg-type]


def _raw(**overrides: object) -> RawEvent:
    data: dict[str, object] = {
        "parser": "syslog",
        "message": "Accepted password for root",
        "raw": "<13>Jan  1 12:00:00 host sshd[1]: Accepted password for root",
        "source_type": "syslog",
        "ts_raw": "2026-01-01T12:00:00Z",
        "host": "host",
        "user_name": "root",
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.1",
        "src_port": 4444,
        "dst_port": 22,
        "protocol": "tcp",
        "action": "accepted",
        "outcome": "success",
        "severity": "high",
    }
    data.update(overrides)
    return RawEvent(**data)  # type: ignore[arg-type]


def _normalizer() -> EventNormalizer:
    return EventNormalizer(clock=_FixedClock())


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-01-01T12:00:00Z", datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)),
        ("2026-01-01T12:00:00+02:00", datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)),
        ("2026-01-01 12:00:00", datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)),
        ("01/Jan/2026:12:00:00 +0000", datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)),
        ("Jan 01 2026 12:00:00", datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)),
    ],
)
def test_parse_timestamp_normalizes_to_utc(text: str, expected: datetime) -> None:
    assert parse_timestamp(text) == expected


def test_parse_timestamp_returns_none_for_empty_or_invalid() -> None:
    assert parse_timestamp(None) is None
    assert parse_timestamp("   ") is None
    assert parse_timestamp("no es una fecha") is None


def test_normalize_happy_path() -> None:
    result = _normalizer().normalize(_raw(), _ctx())

    assert result.success is True
    event = result.unwrap()
    assert event.case_id == 1
    assert event.batch_id == 2
    assert event.evidence_id == 3
    assert event.source_type is SourceType.SYSLOG
    assert event.outcome is Outcome.SUCCESS
    assert event.severity is Severity.HIGH
    assert event.ingested_at == INGESTED
    assert event.ts_utc == datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert str(event.src_ip) == "10.0.0.5"
    assert event.src_port == 4444
    assert event.fields == {}


def test_normalize_preserves_parser_fields() -> None:
    raw = _raw(fields={"pid": 1234, "facility": "auth"})

    event = _normalizer().normalize(raw, _ctx()).unwrap()

    assert event.fields["pid"] == 1234
    assert event.fields["facility"] == "auth"


def test_normalize_falls_back_on_invalid_enums_and_keeps_original() -> None:
    raw = _raw(source_type="martian", outcome="maybe", severity="catastrophic")

    event = _normalizer().normalize(raw, _ctx()).unwrap()

    assert event.source_type is SourceType.UNKNOWN
    assert event.outcome is Outcome.UNKNOWN
    assert event.severity is Severity.LOW
    assert event.fields["invalid_source_type"] == "martian"
    assert event.fields["invalid_outcome"] == "maybe"
    assert event.fields["invalid_severity"] == "catastrophic"


def test_normalize_uses_configured_default_severity() -> None:
    normalizer = EventNormalizer(clock=_FixedClock(), default_severity=Severity.MEDIUM)

    event = normalizer.normalize(_raw(severity=None), _ctx()).unwrap()

    assert event.severity is Severity.MEDIUM


def test_normalize_nullifies_invalid_ip_and_port() -> None:
    raw = _raw(src_ip="999.1.1.1", dst_ip="::gg", src_port=70000, dst_port=-5)

    event = _normalizer().normalize(raw, _ctx()).unwrap()

    assert event.src_ip is None
    assert event.dst_ip is None
    assert event.src_port is None
    assert event.dst_port is None
    assert event.fields["invalid_src_ip"] == "999.1.1.1"
    assert event.fields["invalid_src_port"] == 70000
    assert event.fields["invalid_dst_port"] == -5


def test_normalize_keeps_unparsed_timestamp_raw() -> None:
    raw = _raw(ts_raw="ayer por la noche")

    event = _normalizer().normalize(raw, _ctx()).unwrap()

    assert event.ts_utc is None
    assert event.ts_raw == "ayer por la noche"
    assert event.fields["invalid_ts_raw"] == "ayer por la noche"


def test_normalize_returns_failure_on_invalid_base_data() -> None:
    raw = _raw(parser="")

    result = _normalizer().normalize(raw, _ctx())

    assert result.success is False
    assert result.error is not None
    assert result.error.code == "validation_failed"


def test_normalize_does_not_mutate_raw_fields() -> None:
    source_fields = {"src_ip": "keep"}
    raw = _raw(fields=source_fields)

    _normalizer().normalize(raw, _ctx())

    assert source_fields == {"src_ip": "keep"}
    assert isinstance(source_fields, dict)


def test_normalize_respects_case_context_identifiers() -> None:
    event = _normalizer().normalize(_raw(), _ctx(case_id=7, batch_id=8, evidence_id=None)).unwrap()

    assert event.case_id == 7
    assert event.batch_id == 8
    assert event.evidence_id is None


def test_event_type_is_domain_event() -> None:
    event = _normalizer().normalize(_raw(), _ctx()).unwrap()

    assert isinstance(event, Event)


@pytest.mark.parametrize("offset_hours", [-5, 0, 5])
def test_timestamp_offset_conversion(offset_hours: int) -> None:
    moment = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=offset_hours)))
    raw = _raw(ts_raw=moment.isoformat())

    event = _normalizer().normalize(raw, _ctx()).unwrap()

    assert event.ts_utc == moment.astimezone(UTC)


def _iter_events(raws: Iterable[RawEvent], ctx: ParseContext) -> list[Event]:
    normalizer = _normalizer()
    events: list[Event] = []
    for raw in raws:
        result = normalizer.normalize(raw, ctx)
        if result.success:
            events.append(result.unwrap())
    return events


def test_normalize_stream_of_events() -> None:
    raws = [_raw(message=f"msg-{index}") for index in range(5)]

    events = _iter_events(raws, _ctx())

    assert len(events) == 5
    assert [event.message for event in events] == [f"msg-{index}" for index in range(5)]
