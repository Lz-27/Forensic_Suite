"""F1-11: benchmarks de streaming y hashing con memoria acotada."""

from __future__ import annotations

import tracemalloc
from pathlib import Path

import pytest
from forensic_core.ingestion.readers import StreamingLineReader
from forensic_core.security.hashing import hash_file

_benchmark = pytest.importorskip("pytest_benchmark")
BenchmarkFixture = _benchmark.fixture.BenchmarkFixture

pytestmark = pytest.mark.perf

MB = 1024 * 1024
_LINE = "2026-01-01T00:00:00Z host=ws-01 user=ana action=login src=10.0.0.5 status=ok\n"
_LINE_BYTES = len(_LINE.encode("utf-8"))


@pytest.fixture(scope="module")
def log_10mb(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, int]:
    """Log sintético de al menos 10 MB generado en streaming (no en memoria)."""

    target = tmp_path_factory.mktemp("perf-streaming") / "events.log"
    written = 0
    lines = 0
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        while written < 10 * MB:
            handle.write(_LINE)
            written += _LINE_BYTES
            lines += 1
    assert target.stat().st_size == written
    return target, lines


def test_streaming_reads_full_file(log_10mb: tuple[Path, int]) -> None:
    path, expected_lines = log_10mb
    reader = StreamingLineReader(max_line_bytes=8 * 1024)
    lines = sum(1 for _ in reader.iter_lines(path))

    assert lines == expected_lines
    assert reader.stats.complete is True
    assert reader.stats.truncated_lines == 0


def test_streaming_memory_stays_bounded(log_10mb: tuple[Path, int]) -> None:
    path, _ = log_10mb
    reader = StreamingLineReader(max_line_bytes=8 * 1024)

    tracemalloc.start()
    try:
        lines = sum(1 for _ in reader.iter_lines(path))
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    assert lines > 100_000
    # El fichero son 10 MB: si se cargara entero el pico superaría ese tamaño.
    assert peak < 16 * MB, f"pico={peak / MB:.2f} MB"


def test_hashing_memory_stays_bounded(log_10mb: tuple[Path, int]) -> None:
    path, _ = log_10mb
    tracemalloc.start()
    try:
        digest = hash_file(path)
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    assert len(digest.sha256) == 64
    assert len(digest.sha512) == 128
    assert peak < 8 * MB, f"pico={peak / MB:.2f} MB"


def test_streaming_throughput(log_10mb: tuple[Path, int], benchmark: BenchmarkFixture) -> None:
    path, expected_lines = log_10mb
    reader = StreamingLineReader(max_line_bytes=8 * 1024)

    def read() -> int:
        return sum(1 for _ in reader.iter_lines(path))

    result = benchmark(read)

    assert result == expected_lines
    assert benchmark.stats.stats.mean < 1.0, f"media={benchmark.stats.stats.mean:.3f} s"


def test_hashing_throughput(log_10mb: tuple[Path, int], benchmark: BenchmarkFixture) -> None:
    path, _ = log_10mb
    result = benchmark(hash_file, path, algorithms=("sha256", "sha512"))

    assert result.size >= 10 * MB
    assert benchmark.stats.stats.mean < 1.0, f"media={benchmark.stats.stats.mean:.3f} s"
