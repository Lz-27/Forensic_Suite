"""Prueba AST del contrato headless (complementa import-linter en CI)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

FORBIDDEN_OUTSIDE_CLI = {"PyQt6", "fastapi", "app", "matplotlib", "seaborn"}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    return modules


def test_core_does_not_import_desktop_or_web(project_root: Path) -> None:
    offenders: list[str] = []
    for path in (project_root / "forensic_core").rglob("*.py"):
        if "cli" in path.parts:
            continue
        for module in _imports(path):
            if module in FORBIDDEN_OUTSIDE_CLI:
                offenders.append(f"{path.relative_to(project_root)} → {module}")
    assert offenders == []


def test_typer_is_confined_to_cli(project_root: Path) -> None:
    offenders: list[str] = []
    for path in (project_root / "forensic_core").rglob("*.py"):
        if "cli" in path.parts:
            continue
        if "typer" in _imports(path):
            offenders.append(str(path.relative_to(project_root)))
    assert offenders == []


def test_architecture_files_exist(project_root: Path) -> None:
    assert (project_root / "pyproject.toml").is_file()
    assert (project_root / "importlinter.ini").is_file()
    assert (project_root / "forensic_core" / "py.typed").is_file()


def test_packaged_migrations_match_source_of_truth(project_root: Path) -> None:
    source_dir = project_root / "migrations"
    packaged_dir = project_root / "forensic_core" / "storage" / "migrations" / "sql"
    sources = sorted(source_dir.glob("*.sql"))
    assert sources, "No se encontraron migraciones fuente"
    for source in sources:
        packaged = packaged_dir / source.name
        assert packaged.is_file(), f"Falta la migración empaquetada {source.name}"
        assert source.read_bytes() == packaged.read_bytes(), source.name
