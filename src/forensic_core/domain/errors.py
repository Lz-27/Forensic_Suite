"""Errores del dominio, independientes de la infraestructura (F2-07)."""

from __future__ import annotations

__all__ = [
    "ConflictError",
    "DomainError",
    "IdempotencyError",
    "NotFoundError",
    "ValidationFailed",
]


class DomainError(Exception):
    """Error base de la capa de dominio."""

    code = "domain_error"

    def __init__(self, message: str = "") -> None:
        self.message = message
        super().__init__(message or self.__class__.__doc__ or self.code)


class NotFoundError(DomainError):
    """La entidad solicitada no existe."""

    code = "not_found"


class ValidationFailed(DomainError):
    """Los datos de entrada violan una regla de negocio."""

    code = "validation_failed"


class ConflictError(DomainError):
    """La operación choca con el estado actual (duplicado, versión, etc.)."""

    code = "conflict"


class IdempotencyError(ConflictError):
    """La evidencia ya fue procesada y la operación no es idempotente."""

    code = "idempotency_conflict"
