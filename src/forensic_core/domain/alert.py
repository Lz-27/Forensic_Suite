"""Alertas derivadas de reglas y su ciclo de vida (F2-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from forensic_core.domain.common import Severity

__all__ = ["Alert", "AlertStatus"]


class AlertStatus(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class Alert(BaseModel):
    """Alerta deduplicada por ``(case_id, dedup_key)``."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: int | None = Field(default=None, ge=1)
    case_id: int = Field(ge=1)
    rule_id: str = Field(min_length=1)
    event_id: int | None = Field(default=None, ge=1)
    ts_utc: datetime | None = None
    severity: Severity
    status: AlertStatus = AlertStatus.NEW
    assignee_id: int | None = Field(default=None, ge=1)
    title: str = Field(min_length=1)
    description: str | None = None
    technique_ids: list[str] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    dedup_key: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))

    @field_validator("ts_utc", "created_at", "updated_at")
    @classmethod
    def _normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _as_utc(value)

    @model_validator(mode="after")
    def _check_updated_window(self) -> Alert:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at no puede ser anterior a created_at.")
        return self

    @property
    def is_open(self) -> bool:
        return self.status in {
            AlertStatus.NEW,
            AlertStatus.TRIAGED,
            AlertStatus.IN_PROGRESS,
        }

    def transition(self, status: AlertStatus, *, at: datetime | None = None) -> None:
        """Cambia el estado actualizando ``updated_at``."""

        self.status = status
        self.updated_at = _as_utc(at) or datetime.now(tz=UTC)
