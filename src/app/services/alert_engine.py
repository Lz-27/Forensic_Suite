"""
Forensic Suite SOC — Motor de Alertas SIEM
===========================================
Evalúa líneas de texto contra reglas de detección predefinidas.
"""

from __future__ import annotations

import re
from datetime import datetime

from app.core.constants import SIEM_RULES, SiemRule
from app.core.logger import get_logger
from app.models.alert import AlertEvent

logger = get_logger("services.alert_engine")


class AlertEngine:
    """Motor de detección de eventos de seguridad basado en reglas."""

    def __init__(self):
        self.rules: list[SiemRule] = SIEM_RULES
        logger.info(f"AlertEngine iniciado con {len(self.rules)} reglas SIEM")

    def evaluate_lines(
        self, lines: list[str], file_id: int, batch_id: int, filename: str
    ) -> list[AlertEvent]:
        """
        Evalúa una lista de líneas contra todas las reglas SIEM.

        Args:
            lines: Contenido del archivo línea a línea.
            file_id: ID del archivo en BD.
            batch_id: ID del lote.
            filename: Nombre del archivo para contexto.

        Returns:
            Lista de AlertEvent generados.
        """
        alerts: list[AlertEvent] = []
        dummy_id = 0

        for lineno, line in enumerate(lines, start=1):
            line_stripped = line.strip()
            if not line_stripped:
                continue

            for rule in self.rules:
                if rule.pattern.search(line_stripped):
                    # Intentar extraer timestamp de la línea
                    ts = self._extract_timestamp(line_stripped)
                    alerts.append(
                        AlertEvent(
                            id=dummy_id,
                            batch_id=batch_id,
                            file_id=file_id,
                            severity=rule.severity,
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            line_content=line_stripped[:500],  # Límite de 500 chars
                            line_number=lineno,
                            event_timestamp=ts,
                            filename=filename,
                        )
                    )

        logger.debug(f"[{filename}] Alertas generadas: {len(alerts)}")
        return alerts

    @staticmethod
    def _extract_timestamp(line: str) -> datetime | None:
        """Intenta extraer un timestamp de la línea de log."""
        # Patrones comunes de timestamp en logs
        patterns = [
            r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})",
            r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
        ]
        for pat in patterns:
            match = re.search(pat, line)
            if match:
                try:
                    raw = match.group(1)
                    # Intentar parse ISO
                    return datetime.fromisoformat(raw.replace("T", " "))
                except ValueError:
                    pass
        return datetime.now()
