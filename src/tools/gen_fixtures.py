"""Generador reproducible del corpus sintético de pruebas (F0-10).

Uso::

    python tools/gen_fixtures.py --out-dir tests/fixtures/corpus --seed 1337

Produce logs de autenticación, Apache, Syslog RFC 5424, NDJSON, CSV, ZIP, GZIP
y un PCAP mínimo válido. Todos los timestamps y contenidos son deterministas
para una misma semilla. El EVTX real de muestra se copia desde
``tests/fixtures/corpus/evtx/security_short.evtx`` si existe.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import random
import shutil
import struct
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

CORPUS_VERSION = 1
DEFAULT_SEED = 1337
_BASE_TS = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_STATIC_EVTX = (
    Path(__file__).resolve().parents[1]
    / "tests"
    / "fixtures"
    / "corpus"
    / "evtx"
    / "security_short.evtx"
)
_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def _fmt_apache(ts: datetime) -> str:
    return ts.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _auth_log(rng: random.Random) -> str:
    lines: list[str] = []
    attacker = "203.0.113.45"
    for index in range(20):
        ts = _BASE_TS + timedelta(seconds=index * 3)
        stamp = ts.strftime("%b %e %H:%M:%S")
        lines.append(
            f"{stamp} web01 sshd[{4000 + index}]: Failed password for invalid user "
            f"admin from {attacker} port {45000 + index} ssh2"
        )
    stamp = (_BASE_TS + timedelta(seconds=75)).strftime("%b %e %H:%M:%S")
    lines.append(
        f"{stamp} web01 sshd[9999]: Accepted password for analyst from 198.51.100.10 "
        f"port 55123 ssh2"
    )
    lines.append(
        f"{stamp} web01 sudo: analyst : TTY=pts/0 ; PWD=/home/analyst ; "
        f"USER=root ; COMMAND=/usr/bin/apt update"
    )
    for index in range(5):
        ts = _BASE_TS + timedelta(minutes=5 + index)
        stamp = ts.strftime("%b %e %H:%M:%S")
        user = rng.choice(["deploy", "backup", "monitor"])
        lines.append(
            f"{stamp} web01 sshd[{5000 + index}]: Accepted publickey for {user} "
            f"from 192.0.2.{20 + index} port {60000 + index} ssh2"
        )
    return "\n".join(lines) + "\n"


def _apache_log(rng: random.Random) -> str:
    lines: list[str] = []
    normal = [
        ("GET", "/index.html", 200, 512),
        ("GET", "/assets/app.css", 200, 2048),
        ("GET", "/favicon.ico", 404, 128),
        ("POST", "/api/login", 200, 256),
    ]
    for index in range(60):
        ts = _BASE_TS + timedelta(seconds=index * 2)
        method, path, status, size = normal[index % len(normal)]
        ip = f"198.51.100.{10 + (index % 7)}"
        ua = rng.choice(
            [
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "curl/8.5.0",
                "python-requests/2.32",
            ]
        )
        lines.append(
            f'{ip} - - [{_fmt_apache(ts)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'
        )
    attack_ip = "203.0.113.45"
    attacks = [
        ("GET", "/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--", 500),
        ("GET", "/../../etc/passwd", 403),
        ("GET", "/admin", 401),
        ("GET", "/.env", 404),
    ]
    for index, (method, path, status) in enumerate(attacks):
        ts = _BASE_TS + timedelta(seconds=120 + index)
        lines.append(
            f'{attack_ip} - - [{_fmt_apache(ts)}] "{method} {path} HTTP/1.1" '
            f'{status} 0 "-" "sqlmap/1.8"'
        )
    return "\n".join(lines) + "\n"


def _syslog(rng: random.Random) -> str:
    lines: list[str] = []
    for index in range(25):
        ts = _BASE_TS + timedelta(seconds=index * 4)
        user = rng.choice(["deploy", "analyst", "backup"])
        lines.append(
            f"<34>1 {ts.isoformat().replace('+00:00', 'Z')} web01 sshd {1000 + index} "
            f"ID47 - Accepted publickey for {user} from 192.0.2.{30 + index} "
            f"port {61000 + index} ssh2"
        )
    return "\n".join(lines) + "\n"


def _ndjson(rng: random.Random) -> str:
    lines: list[str] = []
    for index in range(40):
        ts = _BASE_TS + timedelta(seconds=index * 5)
        record = {
            "ts": ts.isoformat().replace("+00:00", "Z"),
            "host": rng.choice(["web01", "db01", "dc01"]),
            "event": rng.choice(["logon", "process_start", "file_access"]),
            "user": rng.choice(["analyst", "svc_backup", "administrator"]),
            "src_ip": f"10.0.{index % 4}.{10 + index % 20}",
            "dst_ip": f"10.0.9.{20 + index % 10}",
            "message": f"evento sintético {index} con ejemplo.com y 203.0.113.45",
        }
        lines.append(json.dumps(record, sort_keys=True, ensure_ascii=False))
    return "\n".join(lines) + "\n"


def _csv_data(rng: random.Random) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=["ts", "host", "user", "src_ip", "severity", "message"],
        lineterminator="\n",
    )
    writer.writeheader()
    for index in range(25):
        ts = _BASE_TS + timedelta(seconds=index * 6)
        writer.writerow(
            {
                "ts": ts.isoformat().replace("+00:00", "Z"),
                "host": rng.choice(["web01", "db01"]),
                "user": rng.choice(["analyst", "admin"]),
                "src_ip": f"198.51.100.{40 + index % 10}",
                "severity": rng.choice(["low", "medium", "high", "critical"]),
                "message": f"registro csv {index} malware.example.net",
            }
        )
    return buffer.getvalue()


def _notes() -> str:
    return (
        "Forensic Suite SOC — corpus sintético\n"
        "===================================\n"
        "Este fichero no contiene datos reales. Se genera con semilla fija\n"
        "para pruebas de ingesta, detección y regresión.\n\n"
        "Dominios reservados: example.com, example.net\n"
        "Rangos reservados: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24\n"
    )


def _zip_bytes(files: dict[str, bytes], *, traversal: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            archive.writestr(info, data)
        if traversal:
            info = zipfile.ZipInfo("../escape.txt", date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            archive.writestr(info, b"path traversal fixture")
    return buffer.getvalue()


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4_packet(
    *,
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    ident: int,
) -> bytes:
    src = bytes(int(part) for part in src_ip.split("."))
    dst = bytes(int(part) for part in dst_ip.split("."))
    total_length = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        ident,
        0x4000,
        64,
        protocol,
        0,
        src,
        dst,
    )
    checksum = _ipv4_checksum(header)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        ident,
        0x4000,
        64,
        protocol,
        checksum,
        src,
        dst,
    )
    return header + payload


def _udp_dns_packet() -> bytes:
    qname = b"\x07example\x03com\x00"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    dns += qname + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns), 0) + dns
    return _ipv4_packet(
        src_ip="192.0.2.10",
        dst_ip="198.51.100.53",
        protocol=17,
        payload=udp,
        ident=1,
    )


def _tcp_syn_packet(port: int, ident: int) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", 50000 + port % 1000, port, 0, 0, 0x50, 0x02, 65535, 0, 0)
    return _ipv4_packet(
        src_ip="203.0.113.45",
        dst_ip="192.0.2.80",
        protocol=6,
        payload=tcp,
        ident=ident,
    )


def _ethernet_frame(payload: bytes) -> bytes:
    return (
        bytes.fromhex("001122334455")
        + bytes.fromhex("66778899aabb")
        + struct.pack("!H", 0x0800)
        + payload
    )


def _pcap() -> bytes:
    packets = [
        _ethernet_frame(_udp_dns_packet()),
        _ethernet_frame(_tcp_syn_packet(80, 2)),
        _ethernet_frame(_tcp_syn_packet(22, 3)),
    ]
    buffer = io.BytesIO()
    buffer.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, packet in enumerate(packets):
        buffer.write(
            struct.pack(
                "<IIII",
                1_767_225_600 + index,
                index * 1000,
                len(packet),
                len(packet),
            )
        )
        buffer.write(packet)
    return buffer.getvalue()


def _manifest(directory: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.name == "MANIFEST.sha256":
            continue
        relative = path.relative_to(directory).as_posix()
        entries[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return entries


def generate_corpus(
    out_dir: str | Path,
    *,
    seed: int = DEFAULT_SEED,
    evtx_source: str | Path | None = None,
    write_manifest: bool = True,
) -> dict[str, Path]:
    """Genera el corpus y devuelve un mapa ``nombre → ruta``."""

    rng = random.Random(seed)
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)

    auth = _auth_log(rng)
    apache = _apache_log(rng)
    syslog = _syslog(rng)
    ndjson = _ndjson(rng)
    csv_data = _csv_data(rng)
    notes = _notes()

    files: dict[str, Path] = {}
    (root / "auth.log").write_text(auth, encoding="utf-8", newline="\n")
    (root / "apache_access.log").write_text(apache, encoding="utf-8", newline="\n")
    (root / "syslog_rfc5424.log").write_text(syslog, encoding="utf-8", newline="\n")
    (root / "events.ndjson").write_text(ndjson, encoding="utf-8", newline="\n")
    (root / "events.csv").write_text(csv_data, encoding="utf-8", newline="\n")
    (root / "notes.txt").write_text(notes, encoding="utf-8", newline="\n")

    bundle = _zip_bytes(
        {
            "logs/auth.log": auth.encode("utf-8"),
            "notes.txt": notes.encode("utf-8"),
        }
    )
    (root / "bundle.zip").write_bytes(bundle)
    (root / "bundle_traversal.zip").write_bytes(
        _zip_bytes({"logs/auth.log": auth.encode("utf-8")}, traversal=True)
    )

    compressed = gzip.compress(auth.encode("utf-8"), mtime=0)
    (root / "auth.log.gz").write_bytes(compressed)
    (root / "capture.pcap").write_bytes(_pcap())

    for name in (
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
    ):
        files[name] = root / name

    source = Path(evtx_source) if evtx_source is not None else _STATIC_EVTX
    if source.exists():
        target = root / "evtx" / source.name
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.resolve() != target.resolve():
            shutil.copyfile(source, target)
        files[f"evtx/{source.name}"] = target

    if write_manifest:
        entries = _manifest(root)
        manifest_path = root / "MANIFEST.sha256"
        manifest_path.write_text(
            "".join(f"{digest}  {name}\n" for name, digest in entries.items()),
            encoding="utf-8",
            newline="\n",
        )
        files["MANIFEST.sha256"] = manifest_path

    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default="tests/fixtures/corpus")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--evtx-source", default=None)
    parser.add_argument("--no-manifest", action="store_true")
    args = parser.parse_args(argv)

    files = generate_corpus(
        args.out_dir,
        seed=args.seed,
        evtx_source=args.evtx_source,
        write_manifest=not args.no_manifest,
    )
    print(json.dumps({name: str(path) for name, path in files.items()}, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
