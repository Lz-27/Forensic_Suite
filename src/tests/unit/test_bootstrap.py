"""F1: bootstrap del administrador sin credenciales por defecto."""

from __future__ import annotations

from pathlib import Path

import pytest
from app.repositories.database import (
    BOOTSTRAP_PASSWORD_ENV,
    BOOTSTRAP_USERNAME,
    DatabaseManager,
    bootstrap_admin_password,
)
from forensic_core.security.passwords import (
    PasswordAlgorithm,
    identify_algorithm,
    verify_password,
)

pytestmark = pytest.mark.unit


def test_password_from_environment_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(BOOTSTRAP_PASSWORD_ENV, "S3gura-Para-Despliegue!")

    assert bootstrap_admin_password() == "S3gura-Para-Despliegue!"


def test_short_environment_password_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(BOOTSTRAP_PASSWORD_ENV, "corta")

    with pytest.raises(ValueError, match=BOOTSTRAP_PASSWORD_ENV):
        bootstrap_admin_password()


def test_generated_password_is_strong_and_random(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(BOOTSTRAP_PASSWORD_ENV, raising=False)

    first = bootstrap_admin_password()
    second = bootstrap_admin_password()

    assert len(first) >= 12
    assert first != second
    assert any(char.islower() for char in first)
    assert any(char.isupper() for char in first)
    assert any(char.isdigit() for char in first)
    assert any(not char.isalnum() for char in first)


def test_seed_creates_argon2_admin_without_default_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(BOOTSTRAP_PASSWORD_ENV, "Bootstrap-Fuerte-2026!")
    manager = DatabaseManager(tmp_path / "bootstrap.db")
    manager.initialize()

    with manager.get_connection() as conn:
        row = conn.execute("SELECT username, password_hash, salt FROM usuarios").fetchone()

    assert row is not None
    assert row["username"] == BOOTSTRAP_USERNAME
    assert row["username"] != "61035728"
    assert identify_algorithm(row["password_hash"]) is PasswordAlgorithm.ARGON2ID
    assert row["salt"] == ""
    assert verify_password("Bootstrap-Fuerte-2026!", row["password_hash"]).valid is True
    # Las credenciales históricas ya no son válidas.
    assert verify_password("271714", row["password_hash"]).valid is False
