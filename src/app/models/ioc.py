"""
Forensic Suite SOC — Modelos de IoCs
======================================
Indicadores de Compromiso extraídos durante el análisis.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.constants import IoCType


@dataclass
class IoCRecord:
    """Un Indicador de Compromiso individual."""

    id: int
    batch_id: int
    file_id: int
    ioc_type: IoCType
    value: str
    frequency: int = 1
    line_number: int = 0
    filename: str = ""

    def __repr__(self) -> str:
        return f"<IoC type={self.ioc_type} value={self.value} freq={self.frequency}>"
