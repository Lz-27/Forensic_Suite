"""Dominio puro: entidades, value objects, enums y errores (F2)."""

from forensic_core.domain.alert import Alert, AlertStatus
from forensic_core.domain.case import Case, CaseMember, CaseStatus, Priority
from forensic_core.domain.common import Outcome, Severity, SourceType
from forensic_core.domain.detection import Detection, RuleKind
from forensic_core.domain.errors import (
    ConflictError,
    DomainError,
    IdempotencyError,
    NotFoundError,
    ValidationFailed,
)
from forensic_core.domain.event import Event
from forensic_core.domain.finding import Finding, FindingStatus
from forensic_core.domain.ioc import IoC, IoCType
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
from forensic_core.domain.result import Result, evidence_idempotency_key, idempotency_key

__all__ = [
    "ROLE_PERMISSIONS",
    "AccessControl",
    "Alert",
    "AlertStatus",
    "AuthorizationAudit",
    "AuthorizationDecision",
    "Case",
    "CaseMember",
    "CaseStatus",
    "ConflictError",
    "Detection",
    "DomainError",
    "Event",
    "Finding",
    "FindingStatus",
    "IdempotencyError",
    "IoC",
    "IoCType",
    "NotFoundError",
    "Outcome",
    "Permission",
    "PermissionDenied",
    "Principal",
    "Priority",
    "Result",
    "RoleName",
    "RuleKind",
    "Severity",
    "SourceType",
    "ValidationFailed",
    "evidence_idempotency_key",
    "idempotency_key",
    "requires",
]
