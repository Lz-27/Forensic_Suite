"""Build reproducible con PyInstaller y comprobación previa (F0-08).

Uso::

    python tools/build.py --check     # valida entorno y spec, no compila
    python tools/build.py             # compila en dist/ForensicSuiteSOC
    python tools/build.py --clean     # limpia build/ y dist/
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "packaging" / "forensic_suite.spec"
ENTRY_POINT = ROOT / "main.py"
MIN_PYTHON = (3, 11)


@dataclass(slots=True)
class BuildCheck:
    ready: bool
    python_version: str
    pyinstaller_version: str | None
    spec_path: str
    entry_point: str
    issues: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def check_build(root: Path = ROOT) -> BuildCheck:
    issues: list[str] = []
    if sys.version_info < MIN_PYTHON:
        issues.append(
            f"Python {sys.version_info.major}.{sys.version_info.minor} < "
            f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
        )

    pyinstaller_version: str | None = None
    if importlib.util.find_spec("PyInstaller") is None:
        issues.append("PyInstaller no está instalado (extra 'build')")
    else:
        from PyInstaller import __version__ as version  # type: ignore[import-not-found]

        pyinstaller_version = version

    spec = root / "packaging" / "forensic_suite.spec"
    entry = root / "main.py"
    if not spec.is_file():
        issues.append(f"Falta el spec: {spec}")
    if not entry.is_file():
        issues.append(f"Falta el entry point: {entry}")

    return BuildCheck(
        ready=not issues,
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        pyinstaller_version=pyinstaller_version,
        spec_path=str(spec),
        entry_point=str(entry),
        issues=issues,
    )


def clean(root: Path = ROOT) -> list[Path]:
    removed: list[Path] = []
    for name in ("build", "dist"):
        target = root / name
        if target.exists():
            shutil.rmtree(target)
            removed.append(target)
    return removed


def build(root: Path = ROOT, *, dry_run: bool = False, clean_first: bool = False) -> int:
    check = check_build(root)
    if not check.ready:
        print(json.dumps(check.to_dict(), indent=2), file=sys.stderr)
        return 1
    if clean_first:
        clean(root)

    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        str(root / "packaging" / "forensic_suite.spec"),
    ]
    if dry_run:
        print(" ".join(command))
        return 0
    return subprocess.call(command, cwd=root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Solo valida el entorno.")
    parser.add_argument("--dry-run", action="store_true", help="Imprime el comando.")
    parser.add_argument("--clean", action="store_true", help="Limpia build/ y dist/.")
    args = parser.parse_args(argv)

    if args.check:
        result = check_build()
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.ready else 1
    if args.clean:
        for path in clean():
            print(f"Eliminado: {path}")
        return 0
    return build(dry_run=args.dry_run, clean_first=True)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
