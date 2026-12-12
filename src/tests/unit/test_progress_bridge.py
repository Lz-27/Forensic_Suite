"""F2-08: el puente Qt traduce eventos del núcleo a señales."""

from __future__ import annotations

import pytest
from app.workers.progress_bridge import ProgressSignalBridge
from forensic_core.observability.events import (
    EventBus,
    OperationCompleted,
    OperationFailed,
    OperationStarted,
    ProgressEvent,
)

pytestmark = pytest.mark.unit


def _collect(signal):  # type: ignore[no-untyped-def]
    received: list[tuple[object, ...]] = []
    signal.connect(lambda *args: received.append(args))
    return received


def test_progress_event_becomes_qt_signal() -> None:
    bus = EventBus()
    bridge = ProgressSignalBridge(bus)
    try:
        received = _collect(bridge.progressChanged)
        bus.publish(ProgressEvent(operation="scan", current=3, total=10, message="archivo.txt"))
        assert received == [(3, 10, "archivo.txt")]
    finally:
        bridge.close()


def test_operation_lifecycle_events_are_translated() -> None:
    bus = EventBus()
    bridge = ProgressSignalBridge(bus)
    try:
        started = _collect(bridge.operationStarted)
        completed = _collect(bridge.operationCompleted)
        failed = _collect(bridge.operationFailed)

        bus.publish(OperationStarted(operation="scan", total=5, message="inicio"))
        bus.publish(OperationCompleted(operation="scan", result=42, message="fin"))
        bus.publish(OperationFailed(operation="scan", error="boom", message="fallo"))

        assert started == [("scan", 5, "inicio")]
        assert completed == [("scan", 42, "fin")]
        assert failed == [("scan", "boom", "fallo")]
    finally:
        bridge.close()


def test_close_unsubscribes_from_bus() -> None:
    bus = EventBus()
    bridge = ProgressSignalBridge(bus)
    received = _collect(bridge.eventReceived)
    bridge.close()

    delivered = bus.publish(ProgressEvent(operation="scan", current=1, total=2))

    assert delivered == 0
    assert received == []


def test_all_events_are_forwarded_generically() -> None:
    bus = EventBus()
    bridge = ProgressSignalBridge(bus)
    try:
        received = _collect(bridge.eventReceived)
        bus.publish(ProgressEvent(operation="scan", current=1, total=2))
        assert len(received) == 1
        assert isinstance(received[0][0], ProgressEvent)
    finally:
        bridge.close()
