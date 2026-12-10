"""Corpus sintético determinista y utilizable por las fases siguientes."""

from __future__ import annotations

import gzip
import hashlib
import zipfile
from pathlib import Path

import pytest
from tools.gen_fixtures import generate_corpus

pytestmark = pytest.mark.unit


def test_required_files_exist(synthetic_corpus: dict[str, Path]) -> None:
    required = {
        "auth.log",
        "apache_access.log",
        "syslog_rfc5424.log",
        "events.ndjson",
        "events.csv",
        "notes.txt",
        "bundle.zip",
        "bundle_traversal.zip",
        "auth.log.gz",
        "capture.pcap",
        "MANIFEST.sha256",
    }
    assert required <= set(synthetic_corpus)
    assert all(path.is_file() for path in synthetic_corpus.values())


def test_auth_log_contains_attack_sequence(synthetic_corpus: dict[str, Path]) -> None:
    text = synthetic_corpus["auth.log"].read_text(encoding="utf-8")
    assert text.count("Failed password") == 20
    assert "Accepted password for analyst" in text
    assert "203.0.113.45" in text


def test_pcap_magic_and_record(synthetic_corpus: dict[str, Path]) -> None:
    data = synthetic_corpus["capture.pcap"].read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    assert len(data) > 24
    assert b"example" in data


def test_archives_are_deterministic_and_safe(synthetic_corpus: dict[str, Path]) -> None:
    with zipfile.ZipFile(synthetic_corpus["bundle.zip"]) as archive:
        assert set(archive.namelist()) == {"logs/auth.log", "notes.txt"}
    with zipfile.ZipFile(synthetic_corpus["bundle_traversal.zip"]) as archive:
        assert "../escape.txt" in archive.namelist()
    decompressed = gzip.decompress(synthetic_corpus["auth.log.gz"].read_bytes())
    assert decompressed.startswith(b"Jan")


def test_generation_is_reproducible(tmp_path: Path) -> None:
    first = generate_corpus(tmp_path / "a", seed=4242)
    second = generate_corpus(tmp_path / "b", seed=4242)
    first_manifest = first["MANIFEST.sha256"].read_text(encoding="utf-8")
    second_manifest = second["MANIFEST.sha256"].read_text(encoding="utf-8")
    assert first_manifest == second_manifest

    for name, path in first.items():
        if name == "MANIFEST.sha256":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert digest in first_manifest


def test_manifest_hashes_match(synthetic_corpus: dict[str, Path]) -> None:
    manifest = synthetic_corpus["MANIFEST.sha256"]
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, relative = line.split("  ", 1)
        path = manifest.parent / relative
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest


def test_evtx_sample_is_present_and_has_header(synthetic_corpus: dict[str, Path]) -> None:
    evtx = [path for name, path in synthetic_corpus.items() if name.endswith(".evtx")]
    if not evtx:
        pytest.skip("EVTX de muestra no disponible")
    assert evtx[0].read_bytes()[:8] == b"ElfFile\x00"
