"""Lectura de evidencia en streaming con límites de memoria (F1-06).

* Detección de codificación por muestreo (primeros 64 KB), BOM y
  ``charset-normalizer``; nunca se carga el fichero completo.
* ``readline(size)`` acota la memoria por línea; las líneas que superan
  ``max_line_bytes`` se truncan y se marcan con ``truncated=True``.
* Soporte transparente de ``.gz`` y contadores de progreso auditables.
"""

from __future__ import annotations

import codecs
import gzip
import io
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from charset_normalizer import from_bytes

__all__ = [
    "FileTooLargeError",
    "LineRecord",
    "ReadStats",
    "ReaderError",
    "StreamingLineReader",
    "detect_encoding",
]

_DEFAULT_ENCODINGS = ("utf-8", "cp1252", "latin-1")
_BOM_ENCODINGS: tuple[tuple[bytes, str], ...] = (
    (b"\xef\xbb\xbf", "utf-8-sig"),
    (b"\xff\xfe\x00\x00", "utf-32"),
    (b"\x00\x00\xfe\xff", "utf-32"),
    (b"\xff\xfe", "utf-16"),
    (b"\xfe\xff", "utf-16"),
)


class ReaderError(RuntimeError):
    """Error de lectura de evidencia."""


class FileTooLargeError(ReaderError):
    """El fichero supera el límite configurado."""


@dataclass(frozen=True, slots=True)
class LineRecord:
    """Línea leída con metadatos de truncado."""

    number: int
    text: str
    truncated: bool = False
    encoding: str = "utf-8"


@dataclass(frozen=True, slots=True)
class ReadStats:
    """Instantánea de la lectura."""

    encoding: str = "utf-8"
    lines: int = 0
    bytes_read: int = 0
    truncated_lines: int = 0
    file_size: int = 0
    complete: bool = True


class StreamingLineReader:
    """Iterador de líneas con memoria acotada."""

    def __init__(
        self,
        *,
        max_line_bytes: int = 64 * 1024,
        max_file_bytes: int | None = None,
        encodings: Iterable[str] = _DEFAULT_ENCODINGS,
        sample_bytes: int = 64 * 1024,
        chunk_bytes: int = 64 * 1024,
    ) -> None:
        if max_line_bytes < 1:
            raise ValueError("max_line_bytes debe ser >= 1.")
        if sample_bytes < 4:
            raise ValueError("sample_bytes debe ser >= 4.")
        if chunk_bytes < 1:
            raise ValueError("chunk_bytes debe ser >= 1.")
        self.max_line_bytes = max_line_bytes
        self.max_file_bytes = max_file_bytes
        self.encodings = tuple(encodings)
        self.sample_bytes = sample_bytes
        self.chunk_bytes = chunk_bytes
        self._stats = ReadStats()

    @property
    def stats(self) -> ReadStats:
        return self._stats

    def iter_lines(
        self,
        path: str | Path,
        *,
        max_lines: int | None = None,
    ) -> Iterator[LineRecord]:
        """Genera líneas sin cargar el fichero completo en memoria."""

        source = Path(path)
        size = source.stat().st_size
        if self.max_file_bytes is not None and size > self.max_file_bytes:
            raise FileTooLargeError(
                f"{source} ocupa {size} bytes y el límite es {self.max_file_bytes}."
            )
        encoding = self.detect_encoding(source)
        lines = 0
        bytes_read = 0
        truncated = 0
        complete = True

        with _open_text(source, encoding) as handle:
            while True:
                if max_lines is not None and lines >= max_lines:
                    complete = False
                    break
                raw = handle.readline(self.max_line_bytes + 1)
                if not raw:
                    break
                is_truncated = False
                if len(raw) > self.max_line_bytes and not raw.endswith("\n"):
                    is_truncated = True
                    while True:
                        rest = handle.readline(self.chunk_bytes)
                        if not rest or rest.endswith("\n"):
                            break

                text = raw.rstrip("\r\n")
                encoded = text.encode(encoding, errors="replace")
                if len(encoded) > self.max_line_bytes:
                    text = encoded[: self.max_line_bytes].decode(encoding, errors="ignore")
                    is_truncated = True
                bytes_read += len(encoded) + 1
                if is_truncated:
                    truncated += 1
                lines += 1
                self._stats = ReadStats(
                    encoding=encoding,
                    lines=lines,
                    bytes_read=bytes_read,
                    truncated_lines=truncated,
                    file_size=size,
                    complete=complete,
                )
                yield LineRecord(
                    number=lines,
                    text=text,
                    truncated=is_truncated,
                    encoding=encoding,
                )

        self._stats = ReadStats(
            encoding=encoding,
            lines=lines,
            bytes_read=bytes_read,
            truncated_lines=truncated,
            file_size=size,
            complete=complete,
        )

    def read_text(
        self,
        path: str | Path,
        *,
        max_lines: int | None = None,
        join_with: str = "\n",
    ) -> str:
        """Devuelve el contenido leído (útil para ficheros pequeños y tests)."""

        return join_with.join(record.text for record in self.iter_lines(path, max_lines=max_lines))

    def detect_encoding(self, path: str | Path) -> str:
        """Detecta codificación con BOM y una muestra de hasta 64 KB."""

        with _open_binary(Path(path)) as handle:
            sample = handle.read(self.sample_bytes)
        return detect_encoding(sample, fallbacks=self.encodings)


def detect_encoding(sample: bytes, *, fallbacks: Iterable[str] = _DEFAULT_ENCODINGS) -> str:
    """Detecta la codificación de una muestra binaria.

    Se prioriza UTF-8 estricto y los fallbacks locales (``cp1252``/``latin-1``)
    frente a conjeturas exóticas de ``charset-normalizer``; así un log español
    no se interpreta como ``cp1250`` por un solo byte.
    """

    for bom, encoding in _BOM_ENCODINGS:
        if sample.startswith(bom):
            return encoding
    if not sample:
        return next(iter(fallbacks), "utf-8")

    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        return "utf-8"

    match = from_bytes(sample).best()
    if match is not None and match.encoding:
        normalized = _normalize_codec(match.encoding)
        allowed = {_normalize_codec(item) for item in fallbacks}
        if normalized in allowed or normalized.startswith("utf"):
            return match.encoding

    for candidate in fallbacks:
        try:
            sample.decode(candidate)
        except (UnicodeDecodeError, LookupError):
            continue
        return candidate
    return "utf-8"


def _normalize_codec(name: str) -> str:
    try:
        return codecs.lookup(name).name
    except LookupError:
        return name.lower()


@contextmanager
def _open_binary(path: Path) -> Iterator[io.BufferedIOBase]:
    """Abre un fichero normal o gzip como binario."""

    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rb") as handle:
            yield handle
        return
    with path.open("rb") as handle:
        yield handle


@contextmanager
def _open_text(path: Path, encoding: str) -> Iterator[io.TextIOBase]:
    """Abre el fichero con un decodificador tolerante y ``newline`` explícito."""

    with _open_binary(path) as binary:
        wrapper = io.TextIOWrapper(
            cast(io.BufferedReader, binary), encoding=encoding, errors="replace", newline=""
        )
        try:
            yield wrapper
        finally:
            wrapper.detach()
