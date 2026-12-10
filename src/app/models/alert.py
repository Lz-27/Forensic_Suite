"""
Forensic Suite SOC — Modelos de Alertas
=========================================
Eventos de seguridad detectados por el motor SIEM.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.core.constants import Severity


@dataclass
class AlertEvent:
    """Evento de alerta generado por una regla SIEM."""

    id: int
    batch_id: int
    file_id: int
    severity: Severity
    rule_id: str
    rule_name: str
    line_content: str
    line_number: int
    event_timestamp: datetime | None = None
    filename: str = ""

    def __repr__(self) -> str:
        return f"<Alert rule={self.rule_id} sev={self.severity} line={self.line_number}>"
