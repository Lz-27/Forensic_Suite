"""Control de acceso basado en permisos (F1-04).

El dominio no conoce la UI ni la base de datos: recibe un ``Principal`` y
devuelve una decisión. Toda denegación puede enviarse a un sumidero de
auditoría, de modo que el adaptador la persista en ``security_events``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from functools import wraps
from typing import Any, ParamSpec, TypeVar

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

P = ParamSpec("P")
R = TypeVar("R")


class Permission(StrEnum):
    """Permisos atómicos de la aplicación."""

    EVIDENCE_READ = "evidence:read"
    EVIDENCE_WRITE = "evidence:write"
    ANALYSIS_RUN = "analysis:run"
    ANALYSIS_CANCEL = "analysis:cancel"
    CASE_READ = "case:read"
    CASE_MANAGE = "case:manage"
    REPORT_READ = "report:read"
    REPORT_EXPORT = "report:export"
    INTEL_READ = "intel:read"
    INTEL_MANAGE = "intel:manage"
    USER_MANAGE = "user:manage"
    SETTINGS_MANAGE = "settings:manage"
    AUDIT_READ = "audit:read"
    AUDIT_EXPORT = "audit:export"


class RoleName(StrEnum):
    """Roles canónicos del núcleo headless."""

    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"
    VIEWER = "viewer"


#: Nombres usados por la base legada v1.
LEGACY_ROLE_NAMES: dict[str, RoleName] = {
    "Administrador": RoleName.ADMIN,
    "Analista Forense": RoleName.ANALYST,
    "Auditor": RoleName.AUDITOR,
    "admin": RoleName.ADMIN,
    "analyst": RoleName.ANALYST,
    "auditor": RoleName.AUDITOR,
    "viewer": RoleName.VIEWER,
}

ROLE_PERMISSIONS: dict[RoleName, frozenset[Permission]] = {
    RoleName.ADMIN: frozenset(Permission),
    RoleName.ANALYST: frozenset(
        {
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_WRITE,
            Permission.ANALYSIS_RUN,
            Permission.ANALYSIS_CANCEL,
            Permission.CASE_READ,
            Permission.CASE_MANAGE,
            Permission.REPORT_READ,
            Permission.REPORT_EXPORT,
            Permission.INTEL_READ,
            Permission.INTEL_MANAGE,
        }
    ),
    RoleName.AUDITOR: frozenset(
        {
            Permission.EVIDENCE_READ,
            Permission.CASE_READ,
            Permission.REPORT_READ,
            Permission.REPORT_EXPORT,
            Permission.INTEL_READ,
            Permission.AUDIT_READ,
            Permission.AUDIT_EXPORT,
        }
    ),
    RoleName.VIEWER: frozenset(
        {
            Permission.EVIDENCE_READ,
            Permission.CASE_READ,
            Permission.REPORT_READ,
        }
    ),
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Identidad autenticada con uno o más roles."""

    user_id: int
    username: str
    roles: frozenset[RoleName] = field(default_factory=frozenset)
    extra_permissions: frozenset[Permission] = field(default_factory=frozenset)

    @classmethod
    def from_legacy(
        cls,
        user_id: int,
        username: str,
        legacy_role: str,
        *,
        extra_permissions: frozenset[Permission] = frozenset(),
    ) -> Principal:
        """Construye el principal desde el nombre de rol de la base v1."""

        try:
            role = LEGACY_ROLE_NAMES[legacy_role]
        except KeyError as exc:
            raise ValueError(f"Rol legado desconocido: {legacy_role!r}") from exc
        return cls(
            user_id=user_id,
            username=username,
            roles=frozenset({role}),
            extra_permissions=extra_permissions,
        )

    @property
    def permissions(self) -> frozenset[Permission]:
        granted: set[Permission] = set(self.extra_permissions)
        for role in self.roles:
            granted.update(ROLE_PERMISSIONS.get(role, frozenset()))
        return frozenset(granted)

    def has_permission(self, permission: Permission) -> bool:
        return permission in self.permissions


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Resultado de una comprobación de permiso."""

    allowed: bool
    permission: Permission
    username: str
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True, slots=True)
class AuthorizationAudit:
    """Evento de auditoría de una denegación (o concesión explícita)."""

    user_id: int
    username: str
    permission: Permission
    allowed: bool
    reason: str = ""
    occurred_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


class PermissionDenied(Exception):
    """Se lanza cuando un principal no tiene el permiso requerido."""

    def __init__(self, permission: Permission, principal: Principal) -> None:
        self.permission = permission
        self.principal = principal
        super().__init__(
            f"El usuario {principal.username!r} no tiene el permiso {permission.value!r}."
        )


AuditSink = Callable[[AuthorizationAudit], None]


class AccessControl:
    """Evalúa permisos y audita denegaciones."""

    def __init__(self, audit_sink: AuditSink | None = None) -> None:
        self._audit_sink = audit_sink

    def check(
        self,
        principal: Principal,
        permission: Permission,
        *,
        audit_allowed: bool = False,
    ) -> AuthorizationDecision:
        allowed = principal.has_permission(permission)
        decision = AuthorizationDecision(
            allowed=allowed,
            permission=permission,
            username=principal.username,
            reason="" if allowed else "permission-missing",
        )
        if self._audit_sink is not None and (not allowed or audit_allowed):
            self._audit_sink(
                AuthorizationAudit(
                    user_id=principal.user_id,
                    username=principal.username,
                    permission=permission,
                    allowed=allowed,
                    reason=decision.reason,
                )
            )
        return decision

    def require(self, principal: Principal, permission: Permission) -> None:
        decision = self.check(principal, permission)
        if not decision.allowed:
            raise PermissionDenied(permission, principal)

    def require_any(self, principal: Principal, permissions: frozenset[Permission]) -> Permission:
        for permission in permissions:
            if principal.has_permission(permission):
                return permission
        raise PermissionDenied(next(iter(permissions)), principal)


def requires(
    permission: Permission,
    *,
    access_control: AccessControl | None = None,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Decorador que exige un permiso sobre ``principal`` o ``self.principal``."""

    control = access_control or AccessControl()

    def decorator(function: Callable[P, R]) -> Callable[P, R]:
        @wraps(function)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            principal = _find_principal(args, kwargs)
            if principal is None:
                raise TypeError(
                    "El método decorado con @requires necesita un Principal "
                    "como argumento o en self.principal."
                )
            control.require(principal, permission)
            return function(*args, **kwargs)

        return wrapper

    return decorator


def _find_principal(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Principal | None:
    candidate = kwargs.get("principal")
    if isinstance(candidate, Principal):
        return candidate
    for value in args:
        if isinstance(value, Principal):
            return value
    if args:
        owner_principal = getattr(args[0], "principal", None)
        if isinstance(owner_principal, Principal):
            return owner_principal
    return None
