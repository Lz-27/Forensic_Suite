"""Hashing forense de archivos y manifiestos de integridad (F1-07).

* SHA-256 y SHA-512 en bloques de 1 MB (memoria constante).
* Se toma la firma ``(tamaño, mtime_ns)`` antes y después de leer: si el
  archivo cambia durante el cálculo se lanza ``FileChangedError``.
* El archivo se abre en modo ``rb``; nunca se modifica la evidencia.
* El manifiesto es texto con campos separados por tabuladores, robusto ante
  rutas con espacios y verificable sin cargar los archivos en memoria.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO, TextIO

__all__ = [
    "DEFAULT_ALGORITHMS",
    "FileChangedError",
    "FileDigest",
    "HashAlgorithm",
    "HashError",
    "ManifestEntry",
    "ManifestMismatch",
    "hash_file",
    "hash_many",
    "hash_stream",
    "read_manifest",
    "verify_manifest",
    "write_manifest",
]

MANIFEST_HEADER = "# forensic-suite manifest v1"


class HashError(RuntimeError):
    """Error base de hashing/manifiesto."""


class FileChangedError(HashError):
    """El archivo cambió mientras se calculaba su hash."""


class HashAlgorithm(StrEnum):
    SHA256 = "sha256"
    SHA512 = "sha512"


DEFAULT_ALGORITHMS: tuple[HashAlgorithm, ...] = (
    HashAlgorithm.SHA256,
    HashAlgorithm.SHA512,
)


@dataclass(frozen=True, slots=True)
class FileDigest:
    """Huellas de un archivo junto a su firma de tamaño/mtime."""

    path: Path
    size: int
    mtime_ns: int
    digests: dict[str, str]

    @property
    def sha256(self) -> str:
        return self.digests[HashAlgorithm.SHA256.value]

    @property
    def sha512(self) -> str:
        return self.digests[HashAlgorithm.SHA512.value]

    def digest(self, algorithm: HashAlgorithm | str) -> str:
        key = algorithm.value if isinstance(algorithm, HashAlgorithm) else algorithm
        try:
            return self.digests[key]
        except KeyError as exc:
            raise HashError(f"Algoritmo no calculado: {key}") from exc


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    """Entrada de un manifiesto de integridad."""

    path: str
    size: int
    digests: dict[str, str]


@dataclass(frozen=True, slots=True)
class ManifestMismatch:
    """Discrepancia detectada al verificar un manifiesto."""

    path: str
    reason: str
    expected: str = ""
    actual: str = ""


def hash_file(
    path: str | Path,
    *,
    algorithms: Iterable[HashAlgorithm | str] = DEFAULT_ALGORITHMS,
    chunk_size: int = 1024 * 1024,
) -> FileDigest:
    """Calcula las huellas de un archivo y detecta cambios concurrentes."""

    source = Path(path)
    if chunk_size < 1:
        raise ValueError("chunk_size debe ser >= 1.")
    selected = _normalize_algorithms(algorithms)
    before = _signature(source)
    hashers = {name: hashlib.new(name) for name in selected}
    bytes_read = 0
    with source.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            bytes_read += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)
    after = _signature(source)
    if before != after:
        raise FileChangedError(
            f"{source} cambió durante el hashing (antes={before}, después={after})."
        )
    if bytes_read != before[0]:
        raise FileChangedError(
            f"{source} devolvió {bytes_read} bytes pero su tamaño es {before[0]}."
        )
    return FileDigest(
        path=source,
        size=before[0],
        mtime_ns=before[1],
        digests={name: hasher.hexdigest() for name, hasher in hashers.items()},
    )


def hash_stream(
    stream: BinaryIO,
    *,
    algorithms: Iterable[HashAlgorithm | str] = DEFAULT_ALGORITHMS,
    chunk_size: int = 1024 * 1024,
) -> dict[str, str]:
    """Calcula huellas de un flujo binario ya abierto."""

    if chunk_size < 1:
        raise ValueError("chunk_size debe ser >= 1.")
    selected = _normalize_algorithms(algorithms)
    hashers = {name: hashlib.new(name) for name in selected}
    for chunk in iter(lambda: stream.read(chunk_size), b""):
        for hasher in hashers.values():
            hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def hash_many(
    paths: Iterable[str | Path],
    *,
    algorithms: Iterable[HashAlgorithm | str] = DEFAULT_ALGORITHMS,
    chunk_size: int = 1024 * 1024,
    workers: int = 1,
) -> list[FileDigest]:
    """Calcula hashes en serie o en procesos, preservando el orden de entrada."""

    items = [Path(path) for path in paths]
    selected = _normalize_algorithms(algorithms)
    if workers <= 1 or len(items) <= 1:
        return [hash_file(path, algorithms=selected, chunk_size=chunk_size) for path in items]
    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_hash_worker, str(path), selected, chunk_size) for path in items]
        return [future.result() for future in futures]


def write_manifest(entries: Iterable[FileDigest], path: str | Path) -> Path:
    """Escribe un manifiesto tabulado con SHA-256, SHA-512, tamaño y ruta."""

    destination = Path(path)
    with destination.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(MANIFEST_HEADER + "\n")
        for entry in entries:
            _write_entry(handle, entry)
    return destination


def read_manifest(path: str | Path) -> list[ManifestEntry]:
    """Lee y valida un manifiesto generado por :func:`write_manifest`."""

    entries: list[ManifestEntry] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        first = handle.readline().strip()
        if first != MANIFEST_HEADER:
            raise HashError("Cabecera de manifiesto desconocida.")
        for number, raw in enumerate(handle, start=2):
            line = raw.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) != 4:
                raise HashError(f"Línea {number} inválida en el manifiesto.")
            sha256, sha512, size, relative = parts
            try:
                parsed_size = int(size)
            except ValueError as exc:
                raise HashError(f"Tamaño inválido en la línea {number}.") from exc
            entries.append(
                ManifestEntry(
                    path=relative,
                    size=parsed_size,
                    digests={
                        HashAlgorithm.SHA256.value: sha256,
                        HashAlgorithm.SHA512.value: sha512,
                    },
                )
            )
    return entries


def verify_manifest(
    manifest: Iterable[ManifestEntry],
    base_dir: str | Path,
    *,
    chunk_size: int = 1024 * 1024,
) -> list[ManifestMismatch]:
    """Recalcula los hashes y devuelve las discrepancias encontradas."""

    root = Path(base_dir)
    mismatches: list[ManifestMismatch] = []
    for entry in manifest:
        target = root / entry.path
        if not target.is_file():
            mismatches.append(ManifestMismatch(entry.path, "missing"))
            continue
        digest = hash_file(
            target,
            algorithms=tuple(entry.digests),
            chunk_size=chunk_size,
        )
        if digest.size != entry.size:
            mismatches.append(
                ManifestMismatch(entry.path, "size", str(entry.size), str(digest.size))
            )
            continue
        for algorithm, expected in entry.digests.items():
            if not expected:
                continue
            actual = digest.digests[algorithm]
            if actual != expected:
                mismatches.append(
                    ManifestMismatch(entry.path, f"{algorithm}-mismatch", expected, actual)
                )
    return mismatches


def _write_entry(handle: TextIO, entry: FileDigest) -> None:
    sha256 = entry.digests.get(HashAlgorithm.SHA256.value, "")
    sha512 = entry.digests.get(HashAlgorithm.SHA512.value, "")
    handle.write(f"{sha256}\t{sha512}\t{entry.size}\t{entry.path.as_posix()}\n")


def _hash_worker(path: str, algorithms: tuple[str, ...], chunk_size: int) -> FileDigest:
    return hash_file(path, algorithms=algorithms, chunk_size=chunk_size)


def _normalize_algorithms(algorithms: Iterable[HashAlgorithm | str]) -> tuple[str, ...]:
    selected: list[str] = []
    for algorithm in algorithms:
        name = algorithm.value if isinstance(algorithm, HashAlgorithm) else algorithm.lower()
        if name not in {item.value for item in HashAlgorithm}:
            raise HashError(f"Algoritmo no soportado: {name}")
        if name not in selected:
            selected.append(name)
    if not selected:
        raise HashError("Debe indicarse al menos un algoritmo.")
    return tuple(selected)


def _signature(path: Path) -> tuple[int, int]:
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns
