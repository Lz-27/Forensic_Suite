"""Dominio puro: entidades, value objects, enums y errores (F2)."""

from forensic_core.domain.rbac import (
    ROLE_PERMISSIONS,
    AccessControl,
    AuthorizationAudit,
    AuthorizationDecision,
    Permission,
    PermissionDenied,
    Principal,
    RoleName,
    requires,
)

__all__ = [
    "ROLE_PERMISSIONS",
    "AccessControl",
    "AuthorizationAudit",
    "AuthorizationDecision",
    "Permission",
    "PermissionDenied",
    "Principal",
    "RoleName",
    "requires",
]
