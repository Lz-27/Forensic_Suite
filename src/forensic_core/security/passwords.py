"""Derivación de claves de contraseña con Argon2id/bcrypt y rehash transparente.

El objetivo de F1-01 es abandonar el esquema legado ``sha256(salt+password+salt)``
sin invalidar cuentas existentes: al autenticar se detecta el formato del hash y,
si procede, se reescribe con el algoritmo objetivo.

Formato legado (v1, solo lectura)::

    sha256(salt + password + salt)  ->  salt se guarda en su propia columna

Formatos nuevos (autocontenidos, sin columna de salt)::

    $argon2id$v=19$m=65536,t=3,p=4$...   (argon2-cffi)
    $2b$12$...                            (bcrypt)
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

import bcrypt
from argon2 import PasswordHasher as Argon2Hasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

__all__ = [
    "BCRYPT_MAX_BYTES",
    "LEGACY_ALGORITHM",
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

ARGON2_PREFIX: Final = "$argon2id$"
BCRYPT_PREFIXES: Final = ("$2a$", "$2b$", "$2y$")
LEGACY_ALGORITHM: Final = "legacy-sha256"
BCRYPT_MAX_BYTES: Final = 72
_MAX_PASSWORD_BYTES: Final = 1024


class PasswordAlgorithm(StrEnum):
    """Algoritmo detectado en un hash almacenado."""

    ARGON2ID = "argon2id"
    BCRYPT = "bcrypt"
    LEGACY_SHA256 = LEGACY_ALGORITHM
    UNKNOWN = "unknown"


class PasswordError(ValueError):
    """Entrada de contraseña inválida para el algoritmo solicitado."""


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Resultado de verificar una contraseña contra un hash."""

    valid: bool
    algorithm: PasswordAlgorithm
    needs_rehash: bool = False


def identify_algorithm(encoded_hash: str) -> PasswordAlgorithm:
    """Identifica el algoritmo de un hash sin intentar verificarlo."""

    if encoded_hash.startswith(ARGON2_PREFIX):
        return PasswordAlgorithm.ARGON2ID
    if encoded_hash.startswith(BCRYPT_PREFIXES):
        return PasswordAlgorithm.BCRYPT
    if encoded_hash.startswith("sha256$") or encoded_hash.startswith("legacy$"):
        return PasswordAlgorithm.LEGACY_SHA256
    return PasswordAlgorithm.UNKNOWN


def _validate_password(password: str, *, max_bytes: int = _MAX_PASSWORD_BYTES) -> bytes:
    encoded = password.encode("utf-8")
    if not encoded:
        raise PasswordError("La contraseña no puede estar vacía.")
    if len(encoded) > max_bytes:
        raise PasswordError(f"La contraseña supera el máximo de {max_bytes} bytes.")
    return encoded


def legacy_hash(password: str, salt: str) -> str:
    """Reproduce el hash SHA-256 del esquema v1 (solo para migrar cuentas)."""

    return hashlib.sha256(f"{salt}{password}{salt}".encode()).hexdigest()


def verify_legacy(password: str, salt: str, encoded_hash: str) -> bool:
    """Verifica un hash legado en tiempo constante."""

    if not encoded_hash or not salt:
        return False
    expected = legacy_hash(password, salt)
    return hmac.compare_digest(expected, encoded_hash)


class PasswordHasher:
    """Hasher configurable con detección y actualización de hashes.

    ``verify`` nunca lanza por un hash corrupto o desconocido: devuelve
    ``valid=False`` para no filtrar detalles al llamador.
    """

    def __init__(
        self,
        algorithm: str | PasswordAlgorithm = PasswordAlgorithm.ARGON2ID,
        *,
        time_cost: int = 3,
        memory_cost_kib: int = 65_536,
        parallelism: int = 4,
        bcrypt_rounds: int = 12,
    ) -> None:
        try:
            self.algorithm = PasswordAlgorithm(algorithm)
        except ValueError as exc:
            raise PasswordError(f"Algoritmo de hash desconocido: {algorithm!r}") from exc
        if self.algorithm is PasswordAlgorithm.LEGACY_SHA256:
            raise PasswordError("El algoritmo legado solo se admite para verificación.")
        if self.algorithm is PasswordAlgorithm.UNKNOWN:
            raise PasswordError("Algoritmo de hash desconocido.")
        if bcrypt_rounds < 10:
            raise PasswordError("bcrypt requiere al menos 10 rondas.")
        if time_cost < 1 or memory_cost_kib < 8 or parallelism < 1:
            raise PasswordError("Parámetros Argon2id fuera de rango.")
        self._argon2 = Argon2Hasher(
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=32,
            salt_len=16,
        )
        self._bcrypt_rounds = bcrypt_rounds

    def hash(self, password: str) -> str:
        """Genera un hash nuevo con el algoritmo objetivo."""

        encoded = _validate_password(password)
        if self.algorithm is PasswordAlgorithm.ARGON2ID:
            return self._argon2.hash(encoded)
        if len(encoded) > BCRYPT_MAX_BYTES:
            raise PasswordError(
                f"bcrypt solo admite {BCRYPT_MAX_BYTES} bytes; usa Argon2id para "
                "contraseñas largas."
            )
        return bcrypt.hashpw(encoded, bcrypt.gensalt(rounds=self._bcrypt_rounds)).decode("ascii")

    def verify(self, password: str, encoded_hash: str) -> VerificationResult:
        """Verifica una contraseña y determina si el hash debe actualizarse."""

        algorithm = identify_algorithm(encoded_hash)
        if algorithm is PasswordAlgorithm.UNKNOWN:
            return VerificationResult(False, algorithm)
        try:
            encoded = _validate_password(password)
        except PasswordError:
            return VerificationResult(False, algorithm)

        valid = False
        outdated = False
        if algorithm is PasswordAlgorithm.ARGON2ID:
            try:
                valid = self._argon2.verify(encoded_hash, encoded)
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                valid = False
            if valid:
                outdated = self._argon2.check_needs_rehash(encoded_hash)
        elif algorithm is PasswordAlgorithm.BCRYPT:
            try:
                valid = bcrypt.checkpw(encoded, encoded_hash.encode("ascii"))
            except ValueError:
                valid = False

        rehash = valid and (algorithm is not self.algorithm or outdated)
        return VerificationResult(valid, algorithm, rehash)

    def needs_rehash(self, encoded_hash: str, password: str) -> bool:
        """Indica si un hash válido debe reescribirse con el algoritmo objetivo."""

        return self.verify(password, encoded_hash).needs_rehash

    def upgrade_if_needed(self, password: str, encoded_hash: str) -> tuple[VerificationResult, str]:
        """Verifica y, si toca, devuelve el hash reescrito con el algoritmo objetivo.

        Devuelve ``(resultado, hash_vigente)``. Si la contraseña no es válida el
        hash devuelto es el original y jamás se reescribe una cuenta.
        """

        result = self.verify(password, encoded_hash)
        if not result.valid:
            return result, encoded_hash
        if result.algorithm is PasswordAlgorithm.LEGACY_SHA256:
            # El hash legado necesita su salt; este método no puede rehashearlo.
            return result, encoded_hash
        if not result.needs_rehash:
            return result, encoded_hash
        return result, self.hash(password)

    @staticmethod
    def verify_legacy_with_upgrade(
        password: str,
        salt: str,
        encoded_hash: str,
    ) -> tuple[bool, str | None]:
        """Verifica un hash v1 y devuelve un hash Argon2id nuevo si procede."""

        if not verify_legacy(password, salt, encoded_hash):
            return False, None
        return True, PasswordHasher().hash(password)


def hash_password(password: str, *, algorithm: str | PasswordAlgorithm = "argon2id") -> str:
    """Atajo para generar un hash con el algoritmo indicado."""

    return PasswordHasher(algorithm).hash(password)


def verify_password(
    password: str,
    encoded_hash: str,
    *,
    algorithm: str | PasswordAlgorithm = "argon2id",
) -> VerificationResult:
    """Atajo para verificar una contraseña contra un hash."""

    return PasswordHasher(algorithm).verify(password, encoded_hash)


def needs_rehash(
    encoded_hash: str,
    *,
    algorithm: str | PasswordAlgorithm = "argon2id",
) -> bool:
    """Indica si un hash válido debería reescribirse con el algoritmo objetivo."""

    hasher = PasswordHasher(algorithm)
    detected = identify_algorithm(encoded_hash)
    if detected is PasswordAlgorithm.UNKNOWN:
        return False
    if detected is not hasher.algorithm:
        return True
    if detected is PasswordAlgorithm.ARGON2ID:
        try:
            return hasher._argon2.check_needs_rehash(encoded_hash)
        except (InvalidHashError, VerificationError):
            return False
    return False


def generate_temporary_password(length: int = 20) -> str:
    """Genera una contraseña aleatoria apta para entrega inicial."""

    if length < 12:
        raise PasswordError("La longitud mínima de una contraseña temporal es 12.")
    lower = "abcdefghijkmnopqrstuvwxyz"
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    digits = "23456789"
    symbols = "!@#$%&*"
    alphabet = lower + upper + digits + symbols
    required = [
        secrets.choice(lower),
        secrets.choice(upper),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
    characters = required + remaining
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)
