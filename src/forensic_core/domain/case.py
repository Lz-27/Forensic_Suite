"""Casos de investigación y pertenencia (F2-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = ["Case", "CaseMember", "CaseStatus", "Priority"]


class CaseStatus(StrEnum):
    NEW = "new"
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"
    ARCHIVED = "archived"

    @property
    def is_open(self) -> bool:
        return self in {CaseStatus.NEW, CaseStatus.OPEN, CaseStatus.IN_PROGRESS}


class Priority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class Case(BaseModel):
    """Expediente que agrupa evidencia, eventos, alertas y hallazgos."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: int | None = Field(default=None, ge=1)
    case_number: str = Field(min_length=1)
    title: str = Field(min_length=1)
    client: str | None = None
    lead_user_id: int | None = Field(default=None, ge=1)
    status: CaseStatus = CaseStatus.NEW
    priority: Priority = Priority.MEDIUM
    classification: str | None = None
    description: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))
    closed_at: datetime | None = None

    @field_validator("created_at", "closed_at")
    @classmethod
    def _normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _as_utc(value)

    @model_validator(mode="after")
    def _check_closed_window(self) -> Case:
        if self.closed_at is not None and self.closed_at < self.created_at:
            raise ValueError("closed_at no puede ser anterior a created_at.")
        return self


class CaseMember(BaseModel):
    """Asignación de un usuario a un caso con un rol concreto."""

    model_config = ConfigDict(extra="forbid")

    case_id: int = Field(ge=1)
    user_id: int = Field(ge=1)
    role: str = Field(min_length=1)
