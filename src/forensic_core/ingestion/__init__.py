"""Ingesta universal: registry, sniffers, parsers y streaming (F3)."""

from forensic_core.ingestion.readers import (
    FileTooLargeError,
    LineRecord,
    ReaderError,
    ReadStats,
    StreamingLineReader,
    detect_encoding,
)

__all__ = [
    "FileTooLargeError",
    "LineRecord",
    "ReadStats",
    "ReaderError",
    "StreamingLineReader",
    "detect_encoding",
]
