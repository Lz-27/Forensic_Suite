"""F1-10: cancelación cooperativa y throttling de progreso."""

from __future__ import annotations

import threading
import time

import pytest
from forensic_core.application.progress import (
    CancellationToken,
    OperationCancelled,
    ProgressReporter,
    iter_with_progress,
)
from forensic_core.observability.events import (
    EventBus,
    OperationCompleted,
    OperationFailed,
    OperationStarted,
    ProgressEvent,
)

pytestmark = pytest.mark.unit


class FakeTime:
    """Reloj monótono controlado por el test."""

    def __init__(self, start: float = 0.0) -> None:
        self.value = start

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def _reporter(
    *,
    total: int = 100,
    interval: float = 0.1,
    token: CancellationToken | None = None,
) -> tuple[ProgressReporter, EventBus, FakeTime]:
    bus = EventBus()
    clock = FakeTime()
    reporter = ProgressReporter(
        bus,
        operation="scan",
        total=total,
        token=token,
        interval_seconds=interval,
        monotonic=clock,
    )
    return reporter, bus, clock


def test_cancellation_token_is_idempotent_and_keeps_first_reason() -> None:
    token = CancellationToken()
    assert token.cancelled is False

    token.cancel("apagado")
    token.cancel("otro motivo")

    assert token.cancelled is True
    assert token.reason == "apagado"
    with pytest.raises(OperationCancelled, match="apagado"):
        token.check()


def test_token_wait_and_reset() -> None:
    token = CancellationToken()
    assert token.wait(0.01) is False

    token.cancel()
    assert token.wait(0) is True

    token.reset()
    assert token.cancelled is False
    assert token.reason == ""
    token.check()  # no lanza


def test_token_can_be_cancelled_from_another_thread() -> None:
    token = CancellationToken()

    def canceller() -> None:
        time.sleep(0.01)
        token.cancel("hilo externo")

    thread = threading.Thread(target=canceller)
    thread.start()
    assert token.wait(2.0) is True
    thread.join()
    assert token.reason == "hilo externo"


def test_progress_is_throttled_by_interval() -> None:
    reporter, bus, clock = _reporter(total=100, interval=0.1)
    events: list[ProgressEvent] = []
    bus.subscribe(ProgressEvent, events.append)

    assert reporter.update(1) is True  # primer avance siempre se publica
    assert reporter.update(2) is False  # dentro de la ventana de 100 ms
    clock.advance(0.05)
    assert reporter.update(3) is False
    clock.advance(0.05)
    assert reporter.update(4) is True

    assert [event.current for event in events] == [1, 4]
    assert all(event.total == 100 for event in events)


def test_zero_interval_and_force_always_emit() -> None:
    reporter, bus, _ = _reporter(total=10, interval=0)
    events: list[ProgressEvent] = []
    bus.subscribe(ProgressEvent, events.append)

    reporter.update(1)
    reporter.update(2)
    reporter.update(3, force=True)

    assert [event.current for event in events] == [1, 2, 3]


def test_final_tick_emits_even_inside_interval() -> None:
    reporter, bus, _ = _reporter(total=5, interval=60)
    events: list[ProgressEvent] = []
    bus.subscribe(ProgressEvent, events.append)

    reporter.update(1)
    for current in range(2, 6):
        reporter.update(current)

    assert events[-1].current == 5
    assert events[-1].percent == 100.0


def test_values_are_clamped_to_total() -> None:
    reporter, _, _ = _reporter(total=5)
    reporter.update(99)
    assert reporter.current == 5


def test_lifecycle_events_and_elapsed() -> None:
    reporter, bus, clock = _reporter(total=4)
    started: list[OperationStarted] = []
    completed: list[OperationCompleted] = []
    bus.subscribe(OperationStarted, started.append)
    bus.subscribe(OperationCompleted, completed.append)

    with reporter:
        clock.advance(1.5)
        reporter.update(2)
        clock.advance(0.5)

    assert started[0].operation == "scan"
    assert completed[0].operation == "scan"
    assert completed[0].elapsed_seconds == 2.0
    assert reporter.finished is True
    assert reporter.update(3) is False


def test_completed_emits_pending_progress_once() -> None:
    reporter, bus, _ = _reporter(total=10, interval=60)
    progress: list[ProgressEvent] = []
    completed: list[OperationCompleted] = []
    bus.subscribe(ProgressEvent, progress.append)
    bus.subscribe(OperationCompleted, completed.append)

    reporter.update(1)
    reporter.update(2)
    reporter.update(3)
    reporter.completed(result={"files": 3})

    assert [event.current for event in progress] == [1, 3]
    assert completed[0].result == {"files": 3}
    assert reporter.completed() == 0  # idempotente


def test_failure_and_cancelled_are_distinguishable() -> None:
    reporter, bus, _ = _reporter()
    failures: list[OperationFailed] = []
    bus.subscribe(OperationFailed, failures.append)

    with pytest.raises(RuntimeError), reporter:
        raise RuntimeError("boom")

    assert failures[0].error_type == "RuntimeError"
    assert failures[0].error == "boom"

    token = CancellationToken()
    token.cancel("detenido")
    cancelled, bus2, _ = _reporter(token=token)
    events: list[OperationFailed] = []
    bus2.subscribe(OperationFailed, events.append)

    with pytest.raises(OperationCancelled), cancelled:
        cancelled.checkpoint()

    assert events[0].error_type == "OperationCancelled"


def test_flush_publishes_only_if_state_changed() -> None:
    reporter, bus, clock = _reporter(total=10, interval=60)
    events: list[ProgressEvent] = []
    bus.subscribe(ProgressEvent, events.append)

    reporter.update(1)
    assert reporter.flush() is False  # nada nuevo que emitir
    reporter.update(2)
    clock.advance(1)
    assert reporter.flush() is True
    assert events[-1].current == 2


def test_iter_with_progress_ticks_and_stops_on_cancel() -> None:
    token = CancellationToken()
    reporter, bus, _ = _reporter(total=5, token=token, interval=0)
    events: list[ProgressEvent] = []
    bus.subscribe(ProgressEvent, events.append)

    seen = list(iter_with_progress(range(5), reporter))
    assert seen == [0, 1, 2, 3, 4]
    assert events[-1].current == 5

    token.cancel("stop")

    def consume() -> list[int]:
        return list(iter_with_progress(range(10), reporter))

    with pytest.raises(OperationCancelled):
        consume()


def test_invalid_configuration() -> None:
    bus = EventBus()
    with pytest.raises(ValueError):
        ProgressReporter(bus, operation="x", interval_seconds=-0.1)
    with pytest.raises(ValueError):
        ProgressReporter(bus, operation="x", total=-1)
