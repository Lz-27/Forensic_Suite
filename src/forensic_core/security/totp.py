"""MFA/TOTP con códigos de recuperación y secretos cifrados en reposo (F1-03).

* ``SecretBox`` deriva una clave Fernet con PBKDF2-HMAC-SHA256 y cifra el
  secreto TOTP antes de persistirlo.
* ``TotpManager`` envuelve ``pyotp``, acepta una ventana de reloj y rechaza
  reutilización del mismo código (replay).
* Los códigos de recuperación se guardan como hashes Argon2id y se consumen una
  sola vez.
"""

from __future__ import annotations

import base64
import hmac
import io
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from forensic_core.security.passwords import PasswordHasher

__all__ = [
    "EnrollmentResult",
    "RecoveryCodeSet",
    "SecretBox",
    "TotpConfig",
    "TotpManager",
    "TotpVerification",
    "generate_recovery_codes",
]

_KDF_SALT = b"forensic-suite/totp/v1"
_KDF_ITERATIONS = 200_000


class SecretBox:
    """Cifra/descifra secretos con Fernet y una clave derivada por PBKDF2."""

    def __init__(self, key: str | bytes) -> None:
        raw = key.encode("ascii") if isinstance(key, str) else key
        try:
            self._fernet = Fernet(raw)
        except (ValueError, TypeError) as exc:
            raise ValueError("Clave Fernet inválida.") from exc

    @classmethod
    def generate_key(cls) -> str:
        """Genera una clave Fernet lista para guardar en un almacén seguro."""

        return Fernet.generate_key().decode("ascii")

    @classmethod
    def from_master_secret(cls, secret: str | bytes) -> SecretBox:
        """Deriva una clave estable a partir de un secreto maestro."""

        material = secret.encode("utf-8") if isinstance(secret, str) else secret
        if len(material) < 16:
            raise ValueError("El secreto maestro debe tener al menos 16 bytes.")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_KDF_SALT,
            iterations=_KDF_ITERATIONS,
        )
        return cls(base64.urlsafe_b64encode(kdf.derive(material)))

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError) as exc:
            raise ValueError("No se pudo descifrar el secreto.") from exc


@dataclass(frozen=True, slots=True)
class TotpConfig:
    """Parámetros del token TOTP."""

    issuer: str = "Forensic Suite SOC"
    digits: int = 6
    interval: int = 30
    valid_window: int = 1

    def __post_init__(self) -> None:
        if self.digits not in (6, 8):
            raise ValueError("digits debe ser 6 u 8.")
        if self.interval < 15:
            raise ValueError("interval debe ser >= 15 segundos.")
        if self.valid_window < 0:
            raise ValueError("valid_window no puede ser negativo.")


@dataclass(frozen=True, slots=True)
class TotpVerification:
    """Resultado de verificar un código TOTP."""

    valid: bool
    counter: int | None = None
    replay: bool = False


@dataclass(frozen=True, slots=True)
class EnrollmentResult:
    """Material de alta MFA; el secreto en claro no debe persistirse."""

    secret: str
    encrypted_secret: str
    provisioning_uri: str
    qr_png: bytes
    recovery_codes: tuple[str, ...]
    recovery_hashes: tuple[str, ...]


class RecoveryCodeSet:
    """Conjunto de códigos de recuperación de un solo uso."""

    def __init__(self, hashes: Iterable[str], *, hasher: PasswordHasher | None = None) -> None:
        self._hashes = list(hashes)
        self._hasher = hasher or _hasher_for_recovery()

    @property
    def remaining(self) -> int:
        return len(self._hashes)

    @property
    def hashes(self) -> tuple[str, ...]:
        return tuple(self._hashes)

    def verify_and_consume(self, code: str) -> tuple[bool, RecoveryCodeSet]:
        """Verifica el código y devuelve un conjunto sin el hash consumido."""

        normalized = _normalize_recovery_code(code)
        if not normalized:
            return False, self
        for index, encoded in enumerate(self._hashes):
            if self._hasher.verify(normalized, encoded).valid:
                remaining = self._hashes[:index] + self._hashes[index + 1 :]
                candidate = RecoveryCodeSet(remaining, hasher=self._hasher)
                return True, candidate
        return False, self


def _hasher_for_recovery() -> PasswordHasher:
    return PasswordHasher("argon2id", time_cost=1, memory_cost_kib=8_192, parallelism=1)


def generate_recovery_codes(count: int = 10, *, length: int = 10) -> tuple[str, ...]:
    """Genera códigos legibles del tipo ``abcde-12345``."""

    if count < 1:
        raise ValueError("count debe ser >= 1.")
    if length < 8:
        raise ValueError("length debe ser >= 8.")
    alphabet = "abcdefghijkmnopqrstuvwxyz23456789"
    codes: list[str] = []
    while len(codes) < count:
        raw = "".join(secrets.choice(alphabet) for _ in range(length))
        half = length // 2
        formatted = f"{raw[:half]}-{raw[half:]}"
        if formatted not in codes:
            codes.append(formatted)
    return tuple(codes)


def hash_recovery_codes(
    codes: Iterable[str],
    *,
    hasher: PasswordHasher | None = None,
) -> tuple[str, ...]:
    """Hashea los códigos para almacenarlos sin texto claro."""

    encoder = hasher or _hasher_for_recovery()
    return tuple(encoder.hash(_normalize_recovery_code(code)) for code in codes)


def _normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch.isalnum())


class TotpManager:
    """Alta y verificación MFA con secreto cifrado."""

    def __init__(
        self,
        *,
        config: TotpConfig | None = None,
        secret_box: SecretBox | None = None,
        recovery_hasher: PasswordHasher | None = None,
    ) -> None:
        self.config = config or TotpConfig()
        self._secret_box = secret_box
        self._recovery_hasher = recovery_hasher or _hasher_for_recovery()

    def enroll(self, username: str, *, recovery_count: int = 10) -> EnrollmentResult:
        """Genera secreto, URI, QR y códigos de recuperación hasheados."""

        secret = pyotp.random_base32()
        if self._secret_box is None:
            raise ValueError("Se requiere SecretBox para cifrar el secreto TOTP.")
        uri = pyotp.TOTP(
            secret,
            digits=self.config.digits,
            interval=self.config.interval,
            issuer=self.config.issuer,
        ).provisioning_uri(name=username, issuer_name=self.config.issuer)
        codes = generate_recovery_codes(recovery_count)
        encrypted = self._secret_box.encrypt(secret)
        return EnrollmentResult(
            secret=secret,
            encrypted_secret=encrypted,
            provisioning_uri=uri,
            qr_png=render_qr_png(uri),
            recovery_codes=codes,
            recovery_hashes=hash_recovery_codes(codes, hasher=self._recovery_hasher),
        )

    def current_code(self, secret: str, *, at: datetime | None = None) -> str:
        totp = self._totp(secret)
        return totp.at(_timestamp(at))

    def verify(
        self,
        secret: str,
        code: str,
        *,
        at: datetime | None = None,
        last_counter: int | None = None,
    ) -> TotpVerification:
        """Verifica el código, su ventana y que no sea un replay."""

        candidate = "".join(ch for ch in code if ch.isdigit())
        if len(candidate) != self.config.digits:
            return TotpVerification(False)
        totp = self._totp(secret)
        moment = at or datetime.now(tz=UTC)
        timestamp = _timestamp(moment)
        counter = totp.timecode(moment)
        for offset in range(-self.config.valid_window, self.config.valid_window + 1):
            if hmac.compare_digest(totp.at(timestamp + offset * self.config.interval), candidate):
                if last_counter is not None and counter + offset <= last_counter:
                    return TotpVerification(False, counter + offset, replay=True)
                return TotpVerification(True, counter + offset)
        return TotpVerification(False)

    def _totp(self, secret: str) -> pyotp.TOTP:
        if not secret:
            raise ValueError("Secreto TOTP vacío.")
        return pyotp.TOTP(
            secret,
            digits=self.config.digits,
            interval=self.config.interval,
        )


def render_qr_png(uri: str) -> bytes:
    """Renderiza la URI de aprovisionamiento como PNG en memoria."""

    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _timestamp(moment: datetime | None) -> int:
    if moment is None:
        moment = datetime.now(tz=UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return int(moment.timestamp())
