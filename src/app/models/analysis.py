"""
Forensic Suite SOC — Modelos de Análisis
=========================================
Modelos para lotes, inventario de archivos y resultados.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.core.constants import AnalysisStatus


@dataclass
class AnalysisBatch:
    """Lote de análisis que agrupa todos los resultados de un escaneo."""

    id: int
    user_id: int
    folder_path: str
    analysis_date: datetime
    total_files: int = 0
    total_iocs: int = 0
    total_alerts: int = 0
    status: AnalysisStatus = AnalysisStatus.PENDING

    def __repr__(self) -> str:
        return f"<Batch id={self.id} status={self.status} files={self.total_files}>"


@dataclass
class FileInventory:
    """Registro de un archivo analizado dentro de un lote."""

    id: int
    batch_id: int
    filename: str
    relative_path: str
    extension: str
    size_bytes: int
    modified_date: datetime
    hash_sha256: str = ""

    @property
    def size_human(self) -> str:
        """Tamaño formateado en KB/MB."""
        if self.size_bytes < 1024:
            return f"{self.size_bytes} B"
        elif self.size_bytes < 1024**2:
            return f"{self.size_bytes / 1024:.1f} KB"
        else:
            return f"{self.size_bytes / 1024**2:.2f} MB"
