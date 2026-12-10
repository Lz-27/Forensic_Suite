"""Configuración tipada, perfiles y precedencia de variables."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from forensic_core.config import IngestSettings, Profile, Settings, load_settings
from pydantic import ValidationError

pytestmark = pytest.mark.unit


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("FORENSIC_"):
            monkeypatch.delenv(key, raising=False)


def test_dev_profile_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    settings = load_settings("dev", env_file=tmp_path / "missing.env")
    assert settings.profile is Profile.DEV
    assert settings.app.debug is True
    assert settings.observability.log_json is False
    assert settings.intel.offline is True
    assert settings.storage.auto_migrate is True


def test_prod_and_air_gapped_profiles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    prod = load_settings("prod", env_file=tmp_path / "missing.env")
    assert prod.profile is Profile.PROD
    assert prod.observability.log_json is True
    assert prod.security.audit_chain is True

    air_gapped = load_settings("air-gapped", env_file=tmp_path / "missing.env")
    assert air_gapped.profile is Profile.AIR_GAPPED
    assert air_gapped.intel.offline is True
    assert all(not provider.enabled for provider in air_gapped.intel.providers.values())


def test_environment_wins_over_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setenv("FORENSIC_OBSERVABILITY__LOG_LEVEL", "ERROR")
    settings = load_settings("prod", env_file=tmp_path / "missing.env")
    assert settings.observability.log_level == "ERROR"


def test_user_env_file_overrides_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    env_file = tmp_path / "custom.env"
    env_file.write_text("FORENSIC_STORAGE__BATCH_SIZE=77\n", encoding="utf-8")
    settings = load_settings("dev", env_file=env_file)
    assert settings.storage.batch_size == 77


def test_invalid_profile_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    with pytest.raises(ValueError, match="Perfil desconocido"):
        load_settings("unknown", env_file=tmp_path / "missing.env")


def test_resolved_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    settings = load_settings("dev", env_file=tmp_path / "missing.env")
    settings.base_dir = tmp_path
    assert settings.resolved_db_path == tmp_path / "data" / "forensic_suite.db"
    settings.ensure_directories()
    assert settings.resolved_db_path.parent.is_dir()
    assert settings.resolved_log_dir.is_dir()


def test_validation_rejects_invalid_limits() -> None:
    with pytest.raises(ValidationError):
        IngestSettings(max_line_kb=0)
    with pytest.raises(ValidationError):
        IngestSettings(max_file_mb=-1)


def test_public_dict_contains_resolved_paths(isolated_settings: Settings) -> None:
    payload = isolated_settings.public_dict()
    assert payload["profile"] == "dev"
    assert "resolved" in payload
    assert payload["resolved"]["db_path"].endswith("forensic_suite.db")
