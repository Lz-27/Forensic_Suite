"""
Forensic Suite SOC — Modelos de Integridad
============================================
Registros de hash SHA-256 para cadena de custodia.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass
class HashRecord:
    """Registro de hash SHA-256 de un archivo en un lote específico."""

    id: int
    batch_id: int
    file_id: int
    hash_sha256: str
    calculated_at: datetime
    verification_status: str = "OK"  # OK | TAMPERED | NOT_FOUND
    filename: str = ""


@dataclass
class IntegrityCheckResult:
    """Resultado de una verificación de integridad entre lotes."""

    filename: str
    original_hash: str
    current_hash: str
    is_intact: bool
    original_batch_id: int
    current_batch_id: int | None = None

    @property
    def status_label(self) -> str:
        return "✓ ÍNTEGRO" if self.is_intact else "✗ ALTERADO"
