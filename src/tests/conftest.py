"""Fixtures compartidas: rutas, configuración aislada y corpus sintético."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

# Las pruebas de UI deben funcionar en CI headless; debe fijarse antes de
# importar PyQt6 en cualquier módulo de test.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture(scope="session")
def project_root() -> Path:
    return PROJECT_ROOT


@pytest.fixture(scope="session")
def synthetic_corpus(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    from tools.gen_fixtures import generate_corpus

    out_dir = tmp_path_factory.mktemp("synthetic-corpus")
    return generate_corpus(out_dir, seed=1337)


@pytest.fixture()
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from forensic_core.config import load_settings

    for key in list(os.environ):
        if key.startswith("FORENSIC_"):
            monkeypatch.delenv(key, raising=False)

    settings = load_settings("dev", env_file=tmp_path / "does-not-exist.env")
    settings.base_dir = tmp_path
    settings.ensure_directories()
    return settings


@pytest.fixture()
def migrations_dir(tmp_path: Path, project_root: Path) -> Path:
    destination = tmp_path / "migrations"
    shutil.copytree(project_root / "migrations", destination)
    return destination


@pytest.fixture()
def core_database(tmp_path: Path, migrations_dir: Path):
    """Base SQLite migrada hasta el esquema núcleo v2 (F2 )."""

    from forensic_core.storage.connection import Database
    from forensic_core.storage.migrations import MigrationRunner

    db_path = tmp_path / "core.db"
    MigrationRunner(
        db_path,
        migrations_dir=migrations_dir,
        backup_dir=tmp_path / "backup",
        backup_before_migration=False,
    ).migrate()
    return Database(db_path)
