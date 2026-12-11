"""F1: criterio de memoria para archivos grandes (1 GB con < 200 MB adicionales).

Este test es opt-in porque generar y leer 1 GB domina el tiempo de la suite::

    FORENSIC_PERF_LARGE=1 pytest tests/perf/test_streaming_large.py

El tamaño por defecto es 1024 MB (el criterio de aceptación). Para una
comprobación rápida::

    FORENSIC_PERF_LARGE=1 FORENSIC_PERF_LARGE_MB=64 pytest tests/perf/test_streaming_large.py
"""

from __future__ import annotations

import os
import tracemalloc
from pathlib import Path

import pytest
from forensic_core.ingestion.readers import StreamingLineReader
from forensic_core.security.hashing import hash_file

MB = 1024 * 1024
BUDGET_MB = 200
_LINE = "2026-01-01T00:00:00Z host=ws-01 user=ana action=login src=10.0.0.5 status=ok extra="

_ENABLED = os.environ.get("FORENSIC_PERF_LARGE", "").strip().lower() in {"1", "true", "yes", "on"}
_TARGET_MB = int(os.environ.get("FORENSIC_PERF_LARGE_MB", "1024"))

pytestmark = [
    pytest.mark.perf,
    pytest.mark.skipif(
        not _ENABLED,
        reason="Test de archivos grandes opt-in con FORENSIC_PERF_LARGE=1",
    ),
]


@pytest.fixture(scope="module")
def large_file(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, int]:
    """Archivo grande generado en streaming, nunca cargado en memoria."""

    target = tmp_path_factory.mktemp("perf-large") / "large.log"
    target_bytes = _TARGET_MB * MB
    written = 0
    lines = 0
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        while written < target_bytes:
            line = f"{_LINE}{lines:012d}\n"
            handle.write(line)
            written += len(line.encode("utf-8"))
            lines += 1
    assert target.stat().st_size == written
    return target, lines


def test_one_gigabyte_streams_within_memory_budget(large_file: tuple[Path, int]) -> None:
    path, expected_lines = large_file
    reader = StreamingLineReader(max_line_bytes=8 * 1024)

    tracemalloc.start()
    try:
        lines = sum(1 for _ in reader.iter_lines(path))
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    assert lines == expected_lines
    assert reader.stats.complete is True
    assert reader.stats.truncated_lines == 0
    assert peak < BUDGET_MB * MB, f"pico={peak / MB:.1f} MB supera {BUDGET_MB} MB"


def test_one_gigabyte_hashing_within_memory_budget(large_file: tuple[Path, int]) -> None:
    path, _ = large_file

    tracemalloc.start()
    try:
        digest = hash_file(path)
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    assert len(digest.sha256) == 64
    assert len(digest.sha512) == 128
    assert peak < BUDGET_MB * MB, f"pico={peak / MB:.1f} MB supera {BUDGET_MB} MB"
