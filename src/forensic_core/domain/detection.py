"""Resultado de un motor de detección (F2-01)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from forensic_core.domain.common import Severity

__all__ = ["Detection", "RuleKind"]

RuleKind = Literal["sigma", "yara", "builtin", "correlation", "anomaly"]


class Detection(BaseModel):
    """Hallazgo producido por una regla sobre uno o más eventos."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    rule_id: str = Field(min_length=1)
    rule_kind: RuleKind
    title: str = Field(min_length=1)
    description: str = ""
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    technique_ids: list[str] = Field(default_factory=list)
    event_ids: list[int] = Field(default_factory=list)
    dedup_key: str = Field(min_length=1)
    evidence: dict[str, Any] = Field(default_factory=dict)
