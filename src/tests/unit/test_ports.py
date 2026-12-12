"""F2-03: contratos de puertos y eventos crudos."""

from __future__ import annotations

import io
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

import pytest
from forensic_core.ports.detection import Detector, StatefulDetector
from forensic_core.ports.parsing import ParseContext, Parser, RawEvent
from forensic_core.ports.repository import Repository

pytestmark = pytest.mark.unit


class _FakeParser:
    name = "fake"

    def sniff(self, head: bytes, path: Path) -> float:
        return 1.0 if head.startswith(b"FAKE") else 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        for line in stream:
            text = line.decode().strip()
            yield RawEvent(
                parser=self.name,
                message=text,
                raw=text,
                source_type=ctx.source_type,
            )


class _FakeRepository:
    def __init__(self) -> None:
        self.items: dict[int, dict[str, object]] = {}

    def get(self, entity_id: int) -> dict[str, object] | None:
        return self.items.get(entity_id)

    def list(self, **filters: object) -> list[dict[str, object]]:
        return list(self.items.values())

    def add(self, entity: dict[str, object]) -> dict[str, object]:
        entity_id = int(entity.get("id", len(self.items) + 1))
        self.items[entity_id] = entity
        return entity

    def add_many(self, entities: Iterable[dict[str, object]]) -> int:
        return sum(1 for entity in entities if self.add(entity) is not None)

    def delete(self, entity_id: int) -> bool:
        return self.items.pop(entity_id, None) is not None


class _FakeDetector:
    rule_id = "builtin-test"

    def evaluate(self, event: int) -> list[str]:
        return ["hit"] if event else []


class _FakeStatefulDetector:
    def on_event(self, event: int, state: dict[str, int]) -> list[str]:
        state["count"] = state.get("count", 0) + 1
        return []

    def on_watermark(self, ts: datetime, state: dict[str, int]) -> list[str]:
        return []


def test_ports_are_runtime_checkable() -> None:
    assert isinstance(_FakeParser(), Parser)
    assert isinstance(_FakeRepository(), Repository)
    assert isinstance(_FakeDetector(), Detector)
    assert isinstance(_FakeStatefulDetector(), StatefulDetector)


def test_raw_event_is_frozen() -> None:
    event = RawEvent(parser="fake", message="m", raw="r")

    assert event.source_type == "unknown"
    assert event.fields == {}
    with pytest.raises(AttributeError):
        event.message = "otro"  # type: ignore[misc]


def test_parse_context_is_frozen_and_keeps_business_keys() -> None:
    ctx = ParseContext(case_id=1, batch_id=2, evidence_id=3, path=Path("x.log"))

    assert ctx.path == Path("x.log")
    with pytest.raises(AttributeError):
        ctx.case_id = 9  # type: ignore[misc]


def test_fake_parser_reads_lines() -> None:
    ctx = ParseContext(case_id=1, batch_id=2, source_type="plaintext")

    events = list(_FakeParser().parse(io.BytesIO(b"uno\ndos\n"), ctx))

    assert [event.message for event in events] == ["uno", "dos"]
    assert all(event.source_type == "plaintext" for event in events)


def test_stateful_detector_contract() -> None:
    state: dict[str, int] = {}
    detector = _FakeStatefulDetector()

    assert detector.on_event(1, state) == []
    assert state == {"count": 1}
    assert detector.on_watermark(datetime.now(tz=UTC), state) == []
