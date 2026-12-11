"""F1-07: SHA-256/SHA-512, detección de cambios y manifiestos."""

from __future__ import annotations

import hashlib
import io
from dataclasses import replace
from pathlib import Path

import pytest
from forensic_core.security import hashing
from forensic_core.security.hashing import (
    FileChangedError,
    HashAlgorithm,
    HashError,
    hash_file,
    hash_many,
    hash_stream,
    read_manifest,
    verify_manifest,
    write_manifest,
)

pytestmark = pytest.mark.unit

PAYLOAD = b"contenido de prueba forense\n"
SHA256 = hashlib.sha256(PAYLOAD).hexdigest()
SHA512 = hashlib.sha512(PAYLOAD).hexdigest()


def _file(tmp_path: Path, name: str = "evidencia.bin") -> Path:
    target = tmp_path / name
    target.write_bytes(PAYLOAD)
    return target


def test_hash_file_matches_hashlib(tmp_path: Path) -> None:
    target = _file(tmp_path)
    digest = hash_file(target)

    assert digest.sha256 == SHA256
    assert digest.sha512 == SHA512
    assert digest.size == len(PAYLOAD)
    assert digest.mtime_ns == target.stat().st_mtime_ns
    assert digest.digest(HashAlgorithm.SHA256) == SHA256


def test_single_algorithm_and_empty_file(tmp_path: Path) -> None:
    target = tmp_path / "vacio.bin"
    target.write_bytes(b"")
    digest = hash_file(target, algorithms=("sha256",))

    assert digest.digests == {"sha256": hashlib.sha256(b"").hexdigest()}
    with pytest.raises(HashError):
        digest.digest("sha512")
    assert digest.size == 0


def test_invalid_parameters(tmp_path: Path) -> None:
    target = _file(tmp_path)
    with pytest.raises(HashError):
        hash_file(target, algorithms=("md5",))
    with pytest.raises(HashError):
        hash_file(target, algorithms=())
    with pytest.raises(ValueError):
        hash_file(target, chunk_size=0)


def test_file_changed_during_read_is_detected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _file(tmp_path)
    signatures = iter([(len(PAYLOAD), 1), (len(PAYLOAD), 2)])
    monkeypatch.setattr(hashing, "_signature", lambda _path: next(signatures))

    with pytest.raises(FileChangedError):
        hash_file(target)


def test_hash_stream() -> None:
    digests = hash_stream(io.BytesIO(PAYLOAD))
    assert digests == {"sha256": SHA256, "sha512": SHA512}


def test_hash_many_preserves_order(tmp_path: Path) -> None:
    first = _file(tmp_path, "a.bin")
    second = _file(tmp_path, "b.bin")

    results = hash_many([first, second], algorithms=("sha256",), workers=2)
    assert [result.path for result in results] == [first, second]
    assert all(result.sha256 == SHA256 for result in results)


def test_manifest_roundtrip_and_verification(tmp_path: Path) -> None:
    target = _file(tmp_path, "ruta con espacios.log")
    digest = replace(hash_file(target), path=Path("ruta con espacios.log"))
    manifest = write_manifest([digest], tmp_path / "MANIFEST.tsv")

    entries = read_manifest(manifest)
    assert len(entries) == 1
    assert entries[0].path == "ruta con espacios.log"
    assert entries[0].size == len(PAYLOAD)
    assert verify_manifest(entries, tmp_path) == []

    target.write_bytes(b"alterado")
    mismatches = verify_manifest(entries, tmp_path)
    assert len(mismatches) == 1
    assert mismatches[0].reason == "size"


def test_manifest_detects_missing_and_hash_mismatch(tmp_path: Path) -> None:
    target = _file(tmp_path, "evidencia.bin")
    digest = replace(hash_file(target), path=Path("evidencia.bin"))
    entries = read_manifest(write_manifest([digest], tmp_path / "MANIFEST.tsv"))

    target.write_bytes(PAYLOAD.replace(b"forense", b"forense"))
    assert verify_manifest(entries, tmp_path) == []

    target.write_bytes(PAYLOAD + b"x")
    mismatches = verify_manifest(entries, tmp_path)
    assert mismatches and mismatches[0].reason == "size"

    target.unlink()
    assert verify_manifest(entries, tmp_path)[0].reason == "missing"


def test_manifest_with_only_sha256(tmp_path: Path) -> None:
    target = _file(tmp_path, "solo256.bin")
    digest = replace(hash_file(target, algorithms=("sha256",)), path=Path("solo256.bin"))
    entries = read_manifest(write_manifest([digest], tmp_path / "MANIFEST.tsv"))
    assert entries[0].digests["sha512"] == ""
    assert verify_manifest(entries, tmp_path) == []


def test_invalid_manifest_is_rejected(tmp_path: Path) -> None:
    bad_header = tmp_path / "bad-header.tsv"
    bad_header.write_text("hola\n", encoding="utf-8")
    with pytest.raises(HashError, match="Cabecera"):
        read_manifest(bad_header)

    bad_line = tmp_path / "bad-line.tsv"
    bad_line.write_text("# forensic-suite manifest v1\nsolo-dos\tcampos\n", encoding="utf-8")
    with pytest.raises(HashError, match="Línea"):
        read_manifest(bad_line)
