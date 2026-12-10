"""CLI ``forensic-cli``: init, config, estado y migraciones."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from forensic_core import __version__
from forensic_core.cli.main import app
from typer.testing import CliRunner

pytestmark = pytest.mark.integration


def _invoke(*args: str) -> object:
    runner = CliRunner()
    return runner.invoke(app, list(args), catch_exceptions=False)


def test_version() -> None:
    result = _invoke("version")
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_config_show_json_air_gapped() -> None:
    result = _invoke("config", "show", "--json", "--profile", "air-gapped")
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["profile"] == "air-gapped"
    assert payload["intel"]["offline"] is True


def test_init_skip_db_creates_directories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORENSIC_BASE_DIR", str(tmp_path))
    result = _invoke("init", "--skip-db", "--profile", "dev")
    assert result.exit_code == 0
    assert (tmp_path / "data").is_dir()
    assert (tmp_path / "logs").is_dir()
    assert "Migraciones omitidas" in result.stdout


def test_db_status_and_migrate_json(tmp_path: Path, project_root: Path) -> None:
    db = tmp_path / "cli.db"
    migrations = project_root / "migrations"

    status = _invoke("db", "status", "--json", "--db", str(db), "--migrations-dir", str(migrations))
    assert status.exit_code == 0
    payload = json.loads(status.stdout)
    assert payload["up_to_date"] is False
    assert payload["pending"][0]["version"] == 1
    assert not db.exists()

    dry = _invoke(
        "db",
        "migrate",
        "--json",
        "--dry-run",
        "--db",
        str(db),
        "--migrations-dir",
        str(migrations),
        "--backup-dir",
        str(tmp_path / "backup"),
    )
    assert dry.exit_code == 0
    dry_payload = json.loads(dry.stdout)
    assert dry_payload["dry_run"] is True
    assert dry_payload["applied"][0]["version"] == 1
    assert not db.exists()

    real = _invoke(
        "db",
        "migrate",
        "--json",
        "--db",
        str(db),
        "--migrations-dir",
        str(migrations),
        "--backup-dir",
        str(tmp_path / "backup"),
    )
    assert real.exit_code == 0
    assert db.exists()

    final = _invoke("db", "status", "--json", "--db", str(db), "--migrations-dir", str(migrations))
    assert final.exit_code == 0
    final_payload = json.loads(final.stdout)
    assert final_payload["up_to_date"] is True
    assert final_payload["applied"][0]["version"] == 1


def test_db_status_returns_non_zero_on_checksum_drift(tmp_path: Path, migrations_dir: Path) -> None:
    db = tmp_path / "drift.db"
    args = (
        "db",
        "migrate",
        "--db",
        str(db),
        "--migrations-dir",
        str(migrations_dir),
        "--backup-dir",
        str(tmp_path / "backup"),
    )
    assert _invoke(*args).exit_code == 0

    baseline = migrations_dir / "0001_baseline.sql"
    baseline.write_text(baseline.read_text(encoding="utf-8") + "-- drift\n", encoding="utf-8")

    result = _invoke("db", "status", "--db", str(db), "--migrations-dir", str(migrations_dir))
    assert result.exit_code == 1
    assert "checksum alterado" in result.stdout
