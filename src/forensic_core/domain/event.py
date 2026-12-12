"""Entidad canónica ``Event`` (F2-01).

El evento normalizado es inmutable en la práctica: los motores de detección y
enriquecimiento escriben resultados derivados (``rule_ids``, ``technique_ids``)
sin sobrescribir ``raw``. Las marcas de tiempo se normalizan a UTC.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

from forensic_core.domain.common import Outcome, Severity, SourceType

__all__ = ["Event"]


class Event(BaseModel):
    """Evento canónico persistible y compartido por todos los motores."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: int | None = Field(default=None, ge=1)
    case_id: int = Field(ge=1)
    batch_id: int = Field(ge=1)
    evidence_id: int | None = Field(default=None, ge=1)

    ts_utc: datetime | None = None
    ts_raw: str | None = None
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))

    source_type: SourceType
    parser: str = Field(min_length=1)

    host: str | None = None
    user_name: str | None = None
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    action: str | None = None

    outcome: Outcome = Outcome.UNKNOWN
    severity: Severity = Severity.LOW

    message: str
    raw: str
    fields: dict[str, Any] = Field(default_factory=dict)
    rule_ids: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)

    @field_validator("ts_utc", "ingested_at")
    @classmethod
    def _normalize_utc(cls, value: datetime | None) -> datetime | None:
        """Convierte a UTC; una marca sin zona se interpreta como UTC."""

        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @property
    def has_timestamp(self) -> bool:
        """Indica si el parser pudo reconstruir la marca temporal."""

        return self.ts_utc is not None
