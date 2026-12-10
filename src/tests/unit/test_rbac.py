"""F1-04: matriz rol-permiso, principal y denegaciones auditadas."""

from __future__ import annotations

import pytest
from forensic_core.domain.rbac import (
    ROLE_PERMISSIONS,
    AccessControl,
    AuthorizationAudit,
    Permission,
    PermissionDenied,
    Principal,
    RoleName,
    requires,
)

pytestmark = pytest.mark.unit


def _principal(*roles: RoleName, extra: frozenset[Permission] = frozenset()) -> Principal:
    return Principal(
        user_id=1, username="analista", roles=frozenset(roles), extra_permissions=extra
    )


def test_role_matrix_is_coherent() -> None:
    assert ROLE_PERMISSIONS[RoleName.ADMIN] == frozenset(Permission)
    assert Permission.USER_MANAGE not in ROLE_PERMISSIONS[RoleName.ANALYST]
    assert Permission.EVIDENCE_WRITE in ROLE_PERMISSIONS[RoleName.ANALYST]
    assert Permission.AUDIT_READ in ROLE_PERMISSIONS[RoleName.AUDITOR]
    assert Permission.AUDIT_READ not in ROLE_PERMISSIONS[RoleName.VIEWER]
    assert ROLE_PERMISSIONS[RoleName.VIEWER] <= ROLE_PERMISSIONS[RoleName.AUDITOR]


def test_principal_merges_roles_and_extra_permissions() -> None:
    principal = _principal(RoleName.VIEWER, RoleName.AUDITOR)
    assert principal.has_permission(Permission.AUDIT_READ) is True
    assert principal.has_permission(Permission.EVIDENCE_WRITE) is False

    boosted = _principal(extra=frozenset({Permission.USER_MANAGE}))
    assert boosted.has_permission(Permission.USER_MANAGE) is True


def test_legacy_role_mapping() -> None:
    admin = Principal.from_legacy(7, "root", "Administrador")
    assert admin.roles == frozenset({RoleName.ADMIN})
    analyst = Principal.from_legacy(8, "ana", "Analista Forense")
    assert analyst.has_permission(Permission.ANALYSIS_RUN)

    with pytest.raises(ValueError, match="Rol legado desconocido"):
        Principal.from_legacy(9, "x", "Superusuario")


def test_check_denial_is_audited() -> None:
    events: list[AuthorizationAudit] = []
    control = AccessControl(events.append)
    viewer = _principal(RoleName.VIEWER)

    decision = control.check(viewer, Permission.USER_MANAGE)
    assert decision.allowed is False
    assert bool(decision) is False
    assert len(events) == 1
    assert events[0].allowed is False
    assert events[0].permission is Permission.USER_MANAGE

    allowed = control.check(viewer, Permission.EVIDENCE_READ)
    assert allowed.allowed is True
    assert len(events) == 1  # las concesiones no se auditan por defecto


def test_audit_allowed_option() -> None:
    events: list[AuthorizationAudit] = []
    control = AccessControl(events.append)
    control.check(_principal(RoleName.ADMIN), Permission.AUDIT_READ, audit_allowed=True)
    assert len(events) == 1
    assert events[0].allowed is True


def test_require_raises_permission_denied() -> None:
    control = AccessControl()
    with pytest.raises(PermissionDenied) as info:
        control.require(_principal(RoleName.VIEWER), Permission.REPORT_EXPORT)
    assert info.value.permission is Permission.REPORT_EXPORT
    assert "no tiene el permiso" in str(info.value)


def test_require_any() -> None:
    control = AccessControl()
    principal = _principal(RoleName.ANALYST)
    assert (
        control.require_any(
            principal,
            frozenset({Permission.USER_MANAGE, Permission.ANALYSIS_RUN}),
        )
        is Permission.ANALYSIS_RUN
    )
    with pytest.raises(PermissionDenied):
        control.require_any(principal, frozenset({Permission.USER_MANAGE}))


def test_requires_decorator_with_principal_argument_and_method() -> None:
    control = AccessControl()

    @requires(Permission.ANALYSIS_RUN, access_control=control)
    def run_analysis(principal: Principal) -> str:
        return "ok"

    assert run_analysis(principal=_principal(RoleName.ANALYST)) == "ok"
    with pytest.raises(PermissionDenied):
        run_analysis(principal=_principal(RoleName.VIEWER))

    class Service:
        def __init__(self, principal: Principal) -> None:
            self.principal = principal

        @requires(Permission.REPORT_EXPORT)
        def export(self) -> str:
            return "report"

    assert Service(_principal(RoleName.ANALYST)).export() == "report"
    with pytest.raises(PermissionDenied):
        Service(_principal(RoleName.VIEWER)).export()


def test_requires_without_principal_fails_loudly() -> None:
    @requires(Permission.AUDIT_READ)
    def no_principal() -> None:  # pragma: no cover - no debe ejecutarse
        return None

    with pytest.raises(TypeError, match="necesita un Principal"):
        no_principal()
