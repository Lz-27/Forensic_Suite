"""Autenticación headless con rehash transparente, lockout y auditoría (F1-02).

El servicio no conoce SQLite ni PyQt: depende de un ``CredentialRepository``
pequeño que el adaptador de persistencia implementa. Así la lógica de seguridad
es testeable y reutilizable por CLI, API y escritorio.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol, runtime_checkable

from forensic_core.ports.clock import Clock, SystemClock
from forensic_core.security.passwords import (
    PasswordAlgorithm,
    PasswordError,
    PasswordHasher,
    identify_algorithm,
    verify_legacy,
)
from forensic_core.security.policy import (
    LockoutPolicy,
    LockoutState,
    PasswordAssessment,
    PasswordPolicy,
    evaluate_lockout,
    register_failure,
    register_success,
)

__all__ = [
    "AuthService",
    "AuthStatus",
    "AuthenticationResult",
    "CredentialRecord",
    "CredentialRepository",
    "SecurityEventRecord",
]


class AuthStatus(StrEnum):
    """Resultado posible de una autenticación o cambio de contraseña."""

    SUCCESS = "success"
    INVALID_CREDENTIALS = "invalid-credentials"
    LOCKED = "locked"
    INACTIVE = "inactive"
    PASSWORD_CHANGE_REQUIRED = "password-change-required"  # nosec B105
    WEAK_PASSWORD = "weak-password"  # nosec B105
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class CredentialRecord:
    """Credencial mínima que necesita el servicio."""

    user_id: int
    username: str
    password_hash: str
    salt: str = ""
    active: bool = True
    failed_attempts: int = 0
    locked_until: datetime | None = None
    must_change_password: bool = False
    password_changed_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuthenticationResult:
    """Resultado detallado, sin exponer nunca el hash."""

    status: AuthStatus
    user_id: int | None = None
    username: str | None = None
    rehashed: bool = False
    must_change_password: bool = False
    password_expired: bool = False
    remaining_attempts: int = 0
    locked_seconds: int = 0
    assessment: PasswordAssessment | None = None
    message: str = ""

    @property
    def authenticated(self) -> bool:
        return self.status in {
            AuthStatus.SUCCESS,
            AuthStatus.PASSWORD_CHANGE_REQUIRED,
        }


@dataclass(frozen=True, slots=True)
class SecurityEventRecord:
    """Evento de seguridad persistible (login, lockout, cambio, denegación)."""

    event_type: str
    user_id: int | None = None
    username: str | None = None
    severity: str = "info"
    source_ip: str | None = None
    detail: str = ""


@runtime_checkable
class CredentialRepository(Protocol):
    """Puerto de persistencia que debe implementar el adaptador."""

    def find_by_username(self, username: str) -> CredentialRecord | None: ...

    def update_password_hash(
        self,
        user_id: int,
        password_hash: str,
        *,
        changed_at: datetime,
        must_change: bool,
    ) -> None: ...

    def update_lockout(self, user_id: int, state: LockoutState) -> None: ...

    def record_security_event(self, event: SecurityEventRecord) -> None: ...


class AuthService:
    """Orquesta verificación, lockout, rehash y auditoría."""

    def __init__(
        self,
        repository: CredentialRepository,
        *,
        hasher: PasswordHasher | None = None,
        password_policy: PasswordPolicy | None = None,
        lockout_policy: LockoutPolicy | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._repository = repository
        self._hasher = hasher or PasswordHasher("argon2id")
        self._password_policy = password_policy or PasswordPolicy()
        self._lockout_policy = lockout_policy or LockoutPolicy()
        self._clock = clock or SystemClock()
        self._dummy_hash = self._hasher.hash("dummy-password-for-timing")

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        source_ip: str | None = None,
    ) -> AuthenticationResult:
        """Autentica una credencial y aplica lockout/rehash si procede."""

        normalized = username.strip()
        now = self._clock.utc_now()
        record = self._repository.find_by_username(normalized)
        if record is None:
            # Verificación ficticia para no revelar por tiempo si el usuario existe.
            self._hasher.verify(password, self._dummy_hash)
            self._audit("login_failed", username=normalized, source_ip=source_ip)
            return AuthenticationResult(
                status=AuthStatus.INVALID_CREDENTIALS,
                message="Usuario o contraseña incorrectos.",
            )

        if not record.active:
            self._audit(
                "login_inactive",
                record,
                severity="warning",
                source_ip=source_ip,
            )
            return AuthenticationResult(
                status=AuthStatus.INACTIVE,
                user_id=record.user_id,
                username=record.username,
                message="La cuenta está desactivada.",
            )

        state = LockoutState(record.failed_attempts, record.locked_until)
        decision = evaluate_lockout(state, now=now, policy=self._lockout_policy)
        if decision.locked:
            self._audit(
                "login_locked",
                record,
                severity="warning",
                source_ip=source_ip,
                detail=f"remaining_seconds={decision.remaining_seconds}",
            )
            return AuthenticationResult(
                status=AuthStatus.LOCKED,
                user_id=record.user_id,
                username=record.username,
                locked_seconds=decision.remaining_seconds,
                message=(
                    "Cuenta bloqueada temporalmente. "
                    f"Reintenta en {decision.remaining_seconds // 60 + 1} minuto(s)."
                ),
            )

        if record.locked_until is not None:
            # El bloqueo expiró: se reinicia la ventana de intentos.
            state = LockoutState()

        valid, rehashed = self._verify_credential(record, password)
        if not valid:
            updated = register_failure(state, now=now, policy=self._lockout_policy)
            self._repository.update_lockout(record.user_id, updated)
            remaining = max(0, self._lockout_policy.max_attempts - updated.failed_attempts)
            event = "account_locked" if updated.is_locked(now) else "login_failed"
            self._audit(
                event,
                record,
                severity="warning" if updated.is_locked(now) else "info",
                source_ip=source_ip,
                detail=f"failed_attempts={updated.failed_attempts}",
            )
            return AuthenticationResult(
                status=(
                    AuthStatus.LOCKED if updated.is_locked(now) else AuthStatus.INVALID_CREDENTIALS
                ),
                user_id=record.user_id,
                username=record.username,
                remaining_attempts=remaining,
                locked_seconds=updated.remaining_seconds(now),
                message="Usuario o contraseña incorrectos.",
            )

        changed_at = record.password_changed_at or now
        if rehashed:
            new_hash = self._hasher.hash(password)
            self._repository.update_password_hash(
                record.user_id,
                new_hash,
                changed_at=changed_at,
                must_change=record.must_change_password,
            )
            self._audit(
                "password_rehashed",
                record,
                source_ip=source_ip,
                detail=f"to={self._hasher.algorithm.value}",
            )

        if record.failed_attempts or record.locked_until is not None:
            self._repository.update_lockout(record.user_id, register_success())

        self._audit("login_success", record, source_ip=source_ip)
        expired = self._password_policy.is_expired(changed_at, now=now)
        if record.must_change_password:
            return AuthenticationResult(
                status=AuthStatus.PASSWORD_CHANGE_REQUIRED,
                user_id=record.user_id,
                username=record.username,
                rehashed=rehashed,
                must_change_password=True,
                password_expired=expired,
                message="Debes cambiar la contraseña antes de continuar.",
            )
        return AuthenticationResult(
            status=AuthStatus.SUCCESS,
            user_id=record.user_id,
            username=record.username,
            rehashed=rehashed,
            password_expired=expired,
            message="Autenticación correcta.",
        )

    def change_password(
        self,
        record: CredentialRecord,
        current_password: str,
        new_password: str,
        *,
        source_ip: str | None = None,
    ) -> AuthenticationResult:
        """Cambia la contraseña verificando la actual y la política vigente."""

        valid, _ = self._verify_credential(record, current_password)
        if not valid:
            self._audit("password_change_failed", record, source_ip=source_ip)
            return AuthenticationResult(
                status=AuthStatus.INVALID_CREDENTIALS,
                user_id=record.user_id,
                username=record.username,
                message="La contraseña actual no es correcta.",
            )

        assessment = self._password_policy.assess(new_password, username=record.username)
        if not assessment.valid:
            self._audit(
                "password_change_rejected",
                record,
                severity="warning",
                source_ip=source_ip,
                detail=assessment.reason,
            )
            return AuthenticationResult(
                status=AuthStatus.WEAK_PASSWORD,
                user_id=record.user_id,
                username=record.username,
                assessment=assessment,
                message=assessment.reason,
            )

        now = self._clock.utc_now()
        self._repository.update_password_hash(
            record.user_id,
            self._hasher.hash(new_password),
            changed_at=now,
            must_change=False,
        )
        self._repository.update_lockout(record.user_id, register_success())
        self._audit("password_changed", record, source_ip=source_ip)
        return AuthenticationResult(
            status=AuthStatus.SUCCESS,
            user_id=record.user_id,
            username=record.username,
            assessment=assessment,
            message="Contraseña actualizada.",
        )

    def _verify_credential(self, record: CredentialRecord, password: str) -> tuple[bool, bool]:
        """Devuelve ``(válida, requiere_rehash)`` sin lanzar por entradas raras."""

        algorithm = identify_algorithm(record.password_hash)
        if algorithm is PasswordAlgorithm.UNKNOWN:
            if not record.salt:
                return False, False
            if not verify_legacy(password, record.salt, record.password_hash):
                return False, False
            return True, True
        try:
            result = self._hasher.verify(password, record.password_hash)
        except PasswordError:
            return False, False
        return result.valid, result.needs_rehash

    def _audit(
        self,
        event_type: str,
        record: CredentialRecord | None = None,
        *,
        username: str | None = None,
        severity: str = "info",
        source_ip: str | None = None,
        detail: str = "",
    ) -> None:
        self._repository.record_security_event(
            SecurityEventRecord(
                event_type=event_type,
                user_id=record.user_id if record else None,
                username=record.username if record else username,
                severity=severity,
                source_ip=source_ip,
                detail=detail,
            )
        )
