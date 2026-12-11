"""F1-01: KDF Argon2id/bcrypt, detección de formato y rehash transparente."""

from __future__ import annotations

import bcrypt
import pytest
from forensic_core.security.passwords import (
    BCRYPT_MAX_BYTES,
    PasswordAlgorithm,
    PasswordError,
    PasswordHasher,
    generate_temporary_password,
    hash_password,
    identify_algorithm,
    legacy_hash,
    needs_rehash,
    verify_legacy,
    verify_password,
)

pytestmark = pytest.mark.unit

PASSWORD = "CorrectHorse-Battery-2026!"


def test_argon2id_roundtrip_and_wrong_password() -> None:
    hasher = PasswordHasher("argon2id")
    digest = hasher.hash(PASSWORD)

    assert digest.startswith("$argon2id$")
    assert identify_algorithm(digest) is PasswordAlgorithm.ARGON2ID

    ok = hasher.verify(PASSWORD, digest)
    assert ok.valid is True
    assert ok.needs_rehash is False

    bad = hasher.verify("otra-contraseña", digest)
    assert bad.valid is False


def test_bcrypt_roundtrip_and_rehash_to_argon2() -> None:
    bcrypt_hasher = PasswordHasher("bcrypt", bcrypt_rounds=10)
    digest = bcrypt_hasher.hash(PASSWORD)
    assert digest.startswith("$2b$")

    target = PasswordHasher("argon2id")
    result = target.verify(PASSWORD, digest)
    assert result.valid is True
    assert result.algorithm is PasswordAlgorithm.BCRYPT
    assert result.needs_rehash is True

    upgraded, new_digest = target.upgrade_if_needed(PASSWORD, digest)
    assert upgraded.valid is True
    assert new_digest.startswith("$argon2id$")
    assert target.verify(PASSWORD, new_digest).valid is True


def test_wrong_password_is_never_rehashed() -> None:
    hasher = PasswordHasher("argon2id")
    digest = hasher.hash(PASSWORD)

    result, unchanged = hasher.upgrade_if_needed("incorrecta", digest)
    assert result.valid is False
    assert unchanged == digest


def test_legacy_sha256_migration() -> None:
    salt = "f0a1b2c3"
    legacy = legacy_hash(PASSWORD, salt)

    assert verify_legacy(PASSWORD, salt, legacy) is True
    assert verify_legacy("incorrecta", salt, legacy) is False
    assert identify_algorithm(legacy) is PasswordAlgorithm.UNKNOWN

    valid, replacement = PasswordHasher.verify_legacy_with_upgrade(PASSWORD, salt, legacy)
    assert valid is True
    assert replacement is not None
    assert replacement.startswith("$argon2id$")


def test_unknown_or_corrupt_hash_does_not_raise() -> None:
    hasher = PasswordHasher("argon2id")
    assert hasher.verify(PASSWORD, "no-es-un-hash").valid is False
    assert hasher.verify(PASSWORD, "$argon2id$corrupto").valid is False
    assert hasher.verify(PASSWORD, "$2b$corrupto").valid is False
    assert identify_algorithm("$2b$12$abc") is PasswordAlgorithm.BCRYPT


def test_empty_and_oversized_passwords_are_rejected() -> None:
    hasher = PasswordHasher("argon2id")
    with pytest.raises(PasswordError):
        hasher.hash("")
    with pytest.raises(PasswordError):
        hasher.hash("x" * 1025)

    bcrypt_hasher = PasswordHasher("bcrypt", bcrypt_rounds=10)
    with pytest.raises(PasswordError):
        bcrypt_hasher.hash("x" * (BCRYPT_MAX_BYTES + 1))


def test_invalid_hasher_configuration() -> None:
    with pytest.raises(PasswordError):
        PasswordHasher("legacy-sha256")
    with pytest.raises(PasswordError):
        PasswordHasher("desconocido")
    with pytest.raises(PasswordError):
        PasswordHasher("bcrypt", bcrypt_rounds=4)


def test_module_level_helpers() -> None:
    digest = hash_password(PASSWORD)
    result = verify_password(PASSWORD, digest)
    assert result.valid is True
    assert needs_rehash(digest) is False

    bcrypt_digest = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=10)).decode()
    assert needs_rehash(bcrypt_digest) is True
    assert verify_password(PASSWORD, bcrypt_digest).valid is True


def test_temporary_password_is_strong_enough() -> None:
    password = generate_temporary_password()
    assert len(password) == 20
    assert any(ch.islower() for ch in password)
    assert any(ch.isupper() for ch in password)
    assert any(ch.isdigit() for ch in password)

    with pytest.raises(PasswordError):
        generate_temporary_password(8)
