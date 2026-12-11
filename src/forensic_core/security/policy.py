"""Política de contraseñas y bloqueo progresivo de cuentas (F1-02).

Todo el módulo es puro y determinista: recibe el instante actual, de modo que
los tests y la auditoría no dependen del reloj del sistema.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

__all__ = [
    "COMMON_PASSWORDS",
    "LockoutDecision",
    "LockoutPolicy",
    "LockoutState",
    "PasswordAssessment",
    "PasswordPolicy",
    "evaluate_lockout",
    "register_failure",
    "register_success",
]

# Lista mínima offline; en producción se amplía desde un diccionario local.
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "123456789",
        "12345678",
        "password",
        "password1",
        "qwerty",
        "qwerty123",
        "abc123",
        "admin",
        "administrator",
        "letmein",
        "welcome",
        "monkey",
        "dragon",
        "iloveyou",
        "sunshine",
        "princess",
        "football",
        "charlie",
        "aa123456",
        "contraseña",
        "españa123",
        "forensic",
        "forensic2026",
    }
)

_SYMBOLS = re.compile(r"[^A-Za-z0-9]")
_UPPER = re.compile(r"[A-Z]")
_LOWER = re.compile(r"[a-z]")
_DIGIT = re.compile(r"\d")
_REPEATED = re.compile(r"(.)\1{2,}")


@dataclass(frozen=True, slots=True)
class PasswordAssessment:
    """Resultado de validar una contraseña candidata."""

    valid: bool
    errors: tuple[str, ...] = ()
    score: int = 0
    entropy_bits: float = 0.0

    @property
    def reason(self) -> str:
        return "; ".join(self.errors) if self.errors else "Política cumplida."


@dataclass(frozen=True, slots=True)
class PasswordPolicy:
    """Reglas mínimas exigibles a una contraseña."""

    min_length: int = 12
    max_length: int = 1024
    require_upper: bool = True
    require_lower: bool = True
    require_digit: bool = True
    require_symbol: bool = True
    forbid_username: bool = True
    forbid_common: bool = True
    max_age_days: int = 90
    history_size: int = 5

    def assess(
        self,
        password: str,
        *,
        username: str | None = None,
    ) -> PasswordAssessment:
        """Valida la contraseña y calcula una puntuación 0-4."""

        errors: list[str] = []
        if len(password) < self.min_length:
            errors.append(f"Debe tener al menos {self.min_length} caracteres.")
        if len(password) > self.max_length:
            errors.append(f"No puede superar {self.max_length} caracteres.")
        if self.require_upper and not _UPPER.search(password):
            errors.append("Debe incluir al menos una mayúscula.")
        if self.require_lower and not _LOWER.search(password):
            errors.append("Debe incluir al menos una minúscula.")
        if self.require_digit and not _DIGIT.search(password):
            errors.append("Debe incluir al menos un dígito.")
        if self.require_symbol and not _SYMBOLS.search(password):
            errors.append("Debe incluir al menos un símbolo.")

        lowered = password.casefold()
        if (
            self.forbid_username
            and username
            and len(username) >= 3
            and username.casefold() in lowered
        ):
            errors.append("No puede contener el nombre de usuario.")
        if self.forbid_common and lowered in COMMON_PASSWORDS:
            errors.append("La contraseña aparece en la lista de contraseñas comunes.")
        if _REPEATED.search(password):
            errors.append("No puede repetir el mismo carácter tres veces seguidas.")

        entropy = _estimate_entropy_bits(password)
        score = _score(password, entropy, errors)
        return PasswordAssessment(not errors, tuple(errors), score, entropy)

    def is_expired(self, changed_at: datetime | None, *, now: datetime | None = None) -> bool:
        """Indica si la contraseña superó su vida útil."""

        if changed_at is None:
            return False
        reference = _ensure_utc(now or datetime.now(tz=UTC))
        return reference - _ensure_utc(changed_at) > timedelta(days=self.max_age_days)


@dataclass(frozen=True, slots=True)
class LockoutState:
    """Estado persistible de intentos fallidos de una cuenta."""

    failed_attempts: int = 0
    locked_until: datetime | None = None

    def is_locked(self, now: datetime | None = None) -> bool:
        if self.locked_until is None:
            return False
        return _ensure_utc(now or datetime.now(tz=UTC)) < _ensure_utc(self.locked_until)

    def remaining_seconds(self, now: datetime | None = None) -> int:
        if self.locked_until is None:
            return 0
        delta = _ensure_utc(self.locked_until) - _ensure_utc(now or datetime.now(tz=UTC))
        return max(0, math.ceil(delta.total_seconds()))


@dataclass(frozen=True, slots=True)
class LockoutPolicy:
    """Umbral y duración del bloqueo."""

    max_attempts: int = 5
    lockout_minutes: int = 15

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts debe ser >= 1")
        if self.lockout_minutes < 1:
            raise ValueError("lockout_minutes debe ser >= 1")


@dataclass(frozen=True, slots=True)
class LockoutDecision:
    """Resultado de evaluar un estado de bloqueo."""

    locked: bool
    remaining_seconds: int = 0
    attempts_left: int = 0


def register_failure(
    state: LockoutState,
    *,
    now: datetime | None = None,
    policy: LockoutPolicy | None = None,
) -> LockoutState:
    """Incrementa el contador y bloquea al alcanzar el umbral."""

    rules = policy or LockoutPolicy()
    reference = _ensure_utc(now or datetime.now(tz=UTC))
    attempts = state.failed_attempts + 1
    if attempts >= rules.max_attempts:
        locked_until = reference + timedelta(minutes=rules.lockout_minutes)
        return LockoutState(failed_attempts=attempts, locked_until=locked_until)
    return LockoutState(failed_attempts=attempts, locked_until=None)


def register_success() -> LockoutState:
    """Reinicia el estado tras una autenticación correcta."""

    return LockoutState(failed_attempts=0, locked_until=None)


def evaluate_lockout(
    state: LockoutState,
    *,
    now: datetime | None = None,
    policy: LockoutPolicy | None = None,
) -> LockoutDecision:
    """Resume si la cuenta está bloqueada y cuántos intentos quedan."""

    rules = policy or LockoutPolicy()
    reference = _ensure_utc(now or datetime.now(tz=UTC))
    if state.locked_until is not None and state.is_locked(reference):
        return LockoutDecision(
            locked=True,
            remaining_seconds=state.remaining_seconds(reference),
            attempts_left=0,
        )
    attempts = 0 if state.locked_until is not None else state.failed_attempts
    return LockoutDecision(
        locked=False,
        remaining_seconds=0,
        attempts_left=max(0, rules.max_attempts - attempts),
    )


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _estimate_entropy_bits(password: str) -> float:
    if not password:
        return 0.0
    alphabet = 0
    if _LOWER.search(password):
        alphabet += 26
    if _UPPER.search(password):
        alphabet += 26
    if _DIGIT.search(password):
        alphabet += 10
    if _SYMBOLS.search(password):
        alphabet += 33
    if alphabet <= 1:
        return 0.0
    return round(len(password) * math.log2(alphabet), 2)


def _score(password: str, entropy_bits: float, errors: list[str]) -> int:
    if errors:
        return 0
    if entropy_bits >= 90:
        return 4
    if entropy_bits >= 70:
        return 3
    if entropy_bits >= 50:
        return 2
    return 1
