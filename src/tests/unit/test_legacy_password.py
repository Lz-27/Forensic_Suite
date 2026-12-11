"""F1: verificación de contraseñas legacy y rehash transparente del login."""

from __future__ import annotations

import pytest
from app.repositories.user_repository import needs_password_rehash, verify_stored_password
from forensic_core.security.passwords import hash_password, legacy_hash

pytestmark = pytest.mark.unit

PASSWORD = "Contrasena-Legacy-2020!"
SALT = "0123456789abcdef0123456789abcdef"


def test_verify_argon2_hash() -> None:
    stored = hash_password(PASSWORD)

    valid, rehash = verify_stored_password(PASSWORD, stored, "")

    assert valid is True
    assert rehash is False


def test_verify_legacy_hash_requests_rehash() -> None:
    stored = legacy_hash(PASSWORD, SALT)

    valid, rehash = verify_stored_password(PASSWORD, stored, SALT)

    assert valid is True
    assert rehash is True


def test_wrong_password_is_rejected() -> None:
    assert verify_stored_password("incorrecta", hash_password(PASSWORD), "") == (False, False)
    assert verify_stored_password("incorrecta", legacy_hash(PASSWORD, SALT), SALT) == (
        False,
        False,
    )


def test_corrupt_hash_never_raises() -> None:
    assert verify_stored_password(PASSWORD, "no-es-un-hash", "") == (False, False)
    assert verify_stored_password(PASSWORD, "$argon2id$corrupto", "") == (False, False)


def test_legacy_without_salt_is_rejected() -> None:
    stored = legacy_hash(PASSWORD, SALT)

    assert verify_stored_password(PASSWORD, stored, "") == (False, False)


def test_needs_password_rehash() -> None:
    assert needs_password_rehash(legacy_hash(PASSWORD, SALT)) is True
    assert needs_password_rehash(hash_password(PASSWORD)) is False


def _manager_with_legacy_user(tmp_path):
    from app.core.constants import Role
    from app.repositories.database import DatabaseManager

    manager = DatabaseManager(tmp_path / "legacy.db")
    manager.initialize()
    with manager.get_connection() as conn:
        role_id = conn.execute(
            "SELECT id FROM roles WHERE nombre = ?", (Role.ANALYST.value,)
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO usuarios (username, password_hash, salt, rol_id, activo) "
            "VALUES (?, ?, ?, ?, 1)",
            ("legacy", legacy_hash(PASSWORD, SALT), SALT, role_id),
        )
    return manager


def test_authenticate_rehashes_legacy_account(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    import app.repositories.user_repository as user_module
    from app.repositories.user_repository import UserRepository
    from forensic_core.security.passwords import PasswordAlgorithm, identify_algorithm

    manager = _manager_with_legacy_user(tmp_path)
    monkeypatch.setattr(user_module, "db_manager", manager)
    repository = UserRepository()

    user = repository.authenticate("legacy", PASSWORD)

    assert user is not None
    assert user.username == "legacy"
    with manager.get_connection() as conn:
        stored = conn.execute(
            "SELECT password_hash, salt FROM usuarios WHERE username = 'legacy'"
        ).fetchone()
    assert identify_algorithm(stored["password_hash"]) is PasswordAlgorithm.ARGON2ID
    assert stored["salt"] == ""

    # La cuenta sigue funcionando con la contraseña original.
    assert repository.authenticate("legacy", PASSWORD) is not None
    assert repository.authenticate("legacy", "incorrecta") is None
