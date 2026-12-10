"""Bus de eventos tipado: suscripción, aislamiento y concurrencia."""

from __future__ import annotations

import threading

import pytest
from forensic_core.observability.events import (
    CoreEvent,
    EventBus,
    OperationCompleted,
    ProgressEvent,
)

pytestmark = pytest.mark.unit


def test_subscribe_and_unsubscribe() -> None:
    bus = EventBus()
    received: list[ProgressEvent] = []
    unsubscribe = bus.subscribe(ProgressEvent, received.append)

    event = ProgressEvent(operation="scan", current=5, total=10)
    assert bus.publish(event) == 1
    assert received == [event]

    unsubscribe()
    assert bus.publish(event) == 0
    assert bus.handler_count() == 0


def test_subscribe_all_receives_every_event() -> None:
    bus = EventBus()
    seen: list[CoreEvent] = []
    bus.subscribe_all(seen.append)
    progress = ProgressEvent(operation="scan", current=1, total=2)
    completed = OperationCompleted(operation="scan", elapsed_seconds=1.5)
    bus.publish(progress)
    bus.publish(completed)
    assert seen == [progress, completed]


def test_handler_failure_does_not_stop_other_handlers() -> None:
    bus = EventBus()
    calls: list[str] = []

    def broken(_event: CoreEvent) -> None:
        raise RuntimeError("boom")

    bus.subscribe(CoreEvent, broken)
    bus.subscribe(CoreEvent, lambda _event: calls.append("ok"))
    assert bus.publish(ProgressEvent(operation="x")) == 1
    assert calls == ["ok"]


def test_progress_percent_is_safe() -> None:
    assert ProgressEvent(current=50, total=200).percent == 25.0
    assert ProgressEvent(current=500, total=200).percent == 100.0
    assert ProgressEvent(current=1, total=0).percent == 0.0
    assert ProgressEvent(current=-5, total=10).percent == 0.0


def test_bus_is_thread_safe() -> None:
    bus = EventBus()
    counter = {"value": 0}
    lock = threading.Lock()

    def handler(_event: CoreEvent) -> None:
        with lock:
            counter["value"] += 1

    bus.subscribe(CoreEvent, handler)
    threads = [
        threading.Thread(target=lambda: [bus.publish(ProgressEvent(current=i)) for i in range(50)])
        for _ in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert counter["value"] == 200
