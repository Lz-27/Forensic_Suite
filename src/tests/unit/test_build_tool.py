"""Comprobaciones del empaquetado PyInstaller."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from tools.build import check_build, clean

pytestmark = pytest.mark.unit


def test_check_build_reports_environment(project_root: Path) -> None:
    result = check_build(project_root)
    assert result.spec_path.endswith("forensic_suite.spec")
    assert result.entry_point.endswith("main.py")
    assert "Falta el spec" not in " ".join(result.issues)
    assert "Falta el entry point" not in " ".join(result.issues)
    if importlib.util.find_spec("PyInstaller") is not None:
        assert result.pyinstaller_version


def test_clean_removes_build_artifacts(tmp_path: Path) -> None:
    (tmp_path / "build").mkdir()
    (tmp_path / "dist").mkdir()
    removed = clean(tmp_path)
    assert len(removed) == 2
    assert not (tmp_path / "build").exists()
    assert not (tmp_path / "dist").exists()
