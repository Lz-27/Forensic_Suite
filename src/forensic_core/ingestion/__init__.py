"""Ingesta universal: registry, sniffers, parsers, streaming y normalización."""

from forensic_core.ingestion.normalizer import EventNormalizer, parse_timestamp
from forensic_core.ingestion.readers import (
    FileTooLargeError,
    LineRecord,
    ReaderError,
    ReadStats,
    StreamingLineReader,
    detect_encoding,
)

__all__ = [
    "EventNormalizer",
    "FileTooLargeError",
    "LineRecord",
    "ReadStats",
    "ReaderError",
    "StreamingLineReader",
    "detect_encoding",
    "parse_timestamp",
]
