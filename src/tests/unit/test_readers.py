"""F1-06: streaming, codificaciones, truncado y gzip."""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest
from forensic_core.ingestion.readers import (
    FileTooLargeError,
    StreamingLineReader,
    detect_encoding,
)
from hypothesis import given, settings
from hypothesis import strategies as st

pytestmark = pytest.mark.unit


def test_reads_utf8_and_reports_stats(tmp_path: Path) -> None:
    source = tmp_path / "events.log"
    source.write_text("uno\ndos\ntres\n", encoding="utf-8")
    reader = StreamingLineReader()

    records = list(reader.iter_lines(source))

    assert [record.text for record in records] == ["uno", "dos", "tres"]
    assert [record.number for record in records] == [1, 2, 3]
    assert reader.stats.lines == 3
    assert reader.stats.truncated_lines == 0
    assert reader.stats.complete is True
    assert reader.stats.file_size == source.stat().st_size


def test_utf8_bom_is_stripped(tmp_path: Path) -> None:
    source = tmp_path / "bom.log"
    source.write_bytes("línea con acentos\n".encode("utf-8-sig"))

    reader = StreamingLineReader()
    records = list(reader.iter_lines(source))

    assert records[0].text == "línea con acentos"
    assert records[0].encoding.startswith("utf")


def test_utf16_bom_is_supported(tmp_path: Path) -> None:
    source = tmp_path / "utf16.log"
    source.write_text("primera línea\nsegunda línea\n", encoding="utf-16")

    records = list(StreamingLineReader().iter_lines(source))

    assert [record.text for record in records] == ["primera línea", "segunda línea"]
    assert records[0].encoding == "utf-16"


def test_cp1252_is_detected(tmp_path: Path) -> None:
    source = tmp_path / "legacy.log"
    source.write_bytes("Acción sospechosa: señuelo\n".encode("cp1252"))

    reader = StreamingLineReader()
    records = list(reader.iter_lines(source))

    assert "Acción sospechosa" in records[0].text
    assert "señuelo" in records[0].text


def test_long_line_is_truncated_without_losing_next_line(tmp_path: Path) -> None:
    source = tmp_path / "long.log"
    source.write_text("x" * 100 + "\nnext\n", encoding="utf-8")
    reader = StreamingLineReader(max_line_bytes=10)

    records = list(reader.iter_lines(source))

    assert len(records) == 2
    assert records[0].truncated is True
    assert records[0].text == "x" * 10
    assert records[1].text == "next"
    assert records[1].truncated is False
    assert reader.stats.truncated_lines == 1


def test_max_lines_stops_and_marks_incomplete(tmp_path: Path) -> None:
    source = tmp_path / "many.log"
    source.write_text("\n".join(f"line-{index}" for index in range(100)), encoding="utf-8")
    reader = StreamingLineReader()

    records = list(reader.iter_lines(source, max_lines=2))

    assert [record.text for record in records] == ["line-0", "line-1"]
    assert reader.stats.complete is False
    assert reader.stats.lines == 2


def test_gzip_is_transparent(tmp_path: Path) -> None:
    source = tmp_path / "auth.log.gz"
    with gzip.open(source, "wb") as handle:
        handle.write(b"uno\ndos\n")
    reader = StreamingLineReader()

    records = list(reader.iter_lines(source))

    assert [record.text for record in records] == ["uno", "dos"]
    assert reader.stats.complete is True


def test_file_too_large_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "big.log"
    source.write_bytes(b"x" * 100)
    with pytest.raises(FileTooLargeError):
        list(StreamingLineReader(max_file_bytes=50).iter_lines(source))


def test_empty_file_and_empty_sample() -> None:
    assert detect_encoding(b"") == "utf-8"


def test_invalid_reader_configuration() -> None:
    with pytest.raises(ValueError):
        StreamingLineReader(max_line_bytes=0)
    with pytest.raises(ValueError):
        StreamingLineReader(sample_bytes=1)
    with pytest.raises(ValueError):
        StreamingLineReader(chunk_bytes=0)


def test_read_text_helper(tmp_path: Path) -> None:
    source = tmp_path / "text.log"
    source.write_text("a\nb\n", encoding="utf-8")
    assert StreamingLineReader().read_text(source) == "a\nb"


@given(
    st.lists(
        st.text(
            alphabet=st.characters(min_codepoint=32, max_codepoint=126), min_size=1, max_size=40
        )
    )
)
@settings(max_examples=50, deadline=None)
def test_ascii_lines_roundtrip(lines: list[str]) -> None:
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as directory:
        source = Path(directory) / "roundtrip.log"
        source.write_text("\n".join(lines), encoding="utf-8")
        reader = StreamingLineReader(max_line_bytes=1024)
        records = list(reader.iter_lines(source))
        assert [record.text for record in records] == lines
