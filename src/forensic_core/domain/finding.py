"""Hallazgos de auditoría y su estado de remediación (F2-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from forensic_core.domain.common import Severity

__all__ = ["Finding", "FindingStatus"]


class FindingStatus(StrEnum):
    OPEN = "open"
    REMEDIATED = "remediated"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"


class Finding(BaseModel):
    """Resultado de un control de auditoría con referencia y remediación."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: int | None = Field(default=None, ge=1)
    case_id: int = Field(ge=1)
    category: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: Severity
    control_ref: str | None = None
    evidence_ref: str | None = None
    description: str | None = None
    remediation: str | None = None
    status: FindingStatus = FindingStatus.OPEN
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))

    @field_validator("created_at")
    @classmethod
    def _normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
