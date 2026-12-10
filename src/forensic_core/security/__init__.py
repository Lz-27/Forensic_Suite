"""Criptografía, KDF, hash chain y gestión de claves (F1)."""

from forensic_core.security.passwords import (
    PasswordAlgorithm,
    PasswordError,
    PasswordHasher,
    VerificationResult,
    generate_temporary_password,
    hash_password,
    identify_algorithm,
    legacy_hash,
    needs_rehash,
    verify_legacy,
    verify_password,
)

__all__ = [
    "PasswordAlgorithm",
    "PasswordError",
    "PasswordHasher",
    "VerificationResult",
    "generate_temporary_password",
    "hash_password",
    "identify_algorithm",
    "legacy_hash",
    "needs_rehash",
    "verify_legacy",
    "verify_password",
]
