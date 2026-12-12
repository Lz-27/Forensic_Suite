"""Tipo ``Result[T]`` e idempotencia por evidencia/hash (F2-07).

Los casos de uso devuelven errores esperables (validación, conflicto,
duplicado) en lugar de lanzarlos; las excepciones se reservan para fallos
inesperados. Las claves de idempotencia derivan de datos estables (caso +
SHA-256 + lote) y no de marcas de tiempo.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from forensic_core.domain.errors import DomainError, ValidationFailed

__all__ = [
    "Result",
    "evidence_idempotency_key",
    "idempotency_key",
]

T = TypeVar("T")
U = TypeVar("U")

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class Result(Generic[T]):
    """Éxito con valor o fallo con un :class:`DomainError`."""

    value: T | None = None
    error: DomainError | None = None

    def __post_init__(self) -> None:
        if (self.value is None) == (self.error is None):
            raise ValueError("Result debe contener exactamente value o error.")

    @property
    def success(self) -> bool:
        return self.error is None

    @classmethod
    def ok(cls, value: T) -> Result[T]:
        return cls(value=value)

    @classmethod
    def fail(cls, error: DomainError) -> Result[T]:
        return cls(error=error)

    def unwrap(self) -> T:
        if self.error is not None or self.value is None:
            raise self.error or DomainError("Result sin valor.")
        return self.value

    def unwrap_or(self, default: T) -> T:
        return self.value if self.error is None and self.value is not None else default

    def map(self, func: Callable[[T], U]) -> Result[U]:
        if self.error is not None or self.value is None:
            return Result[U](error=self.error)
        return Result[U](value=func(self.value))


def idempotency_key(*parts: object) -> str:
    """Deriva una clave estable a partir de las partes indicadas."""

    payload = "\x1f".join(str(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def evidence_idempotency_key(case_id: int, sha256: str, *, batch_id: int | None = None) -> str:
    """Clave de idempotencia para una evidencia dentro de un caso.

    Un mismo archivo (mismo SHA-256) puede ingerirse en lotes distintos del
    mismo caso sin duplicarse si se omite ``batch_id``; incluirlo permite
    reingestas legítimas y controladas.
    """

    digest = sha256.strip().lower()
    if not _SHA256_HEX.match(digest):
        raise ValidationFailed("El hash SHA-256 debe tener 64 caracteres hexadecimales.")
    if case_id < 1:
        raise ValidationFailed("case_id debe ser >= 1.")
    parts: list[object] = [case_id, digest]
    if batch_id is not None:
        parts.append(batch_id)
    return idempotency_key(*parts)
