"""
Forensic Suite SOC — Servicio de Extracción de IoCs
=====================================================
Extrae IPs, correos electrónicos y URLs de archivos de texto usando regex compiladas.
"""

from __future__ import annotations

from collections import Counter
from typing import ClassVar

from app.core.constants import IoCType, Patterns
from app.core.logger import get_logger
from app.models.ioc import IoCRecord

logger = get_logger("services.ioc_extractor")


class IoCExtractor:
    """Extrae Indicadores de Compromiso de contenido de texto."""

    # IPs privadas/reservadas a excluir del inventario
    _UNSPECIFIED_ADDRESS = "0.0.0.0"  # nosec B104
    _EXCLUDED_IPS: ClassVar[set[str]] = {
        "127.0.0.1",
        _UNSPECIFIED_ADDRESS,
        "255.255.255.255",
        "10.0.0.0",
        "172.16.0.0",
        "192.168.0.0",
    }

    def extract_from_lines(
        self, lines: list[str], file_id: int, batch_id: int, filename: str
    ) -> list[IoCRecord]:
        """
        Extrae todos los IoCs de una lista de líneas de texto.

        Args:
            lines: Contenido del archivo línea a línea.
            file_id: ID del archivo en BD.
            batch_id: ID del lote actual.
            filename: Nombre del archivo (para logging).

        Returns:
            Lista de IoCRecord únicos con frecuencias acumuladas.
        """
        ip_counter: Counter[str] = Counter()
        email_counter: Counter[str] = Counter()
        url_counter: Counter[str] = Counter()
        ip_first_line: dict[str, int] = {}
        email_first_line: dict[str, int] = {}
        url_first_line: dict[str, int] = {}

        for lineno, line in enumerate(lines, start=1):
            # Extraer IPs
            for ip in Patterns.IP_V4.findall(line):
                if ip not in self._EXCLUDED_IPS:
                    ip_counter[ip] += 1
                    ip_first_line.setdefault(ip, lineno)

            # Extraer Emails
            for email in Patterns.EMAIL.findall(line):
                email_counter[email.lower()] += 1
                email_first_line.setdefault(email.lower(), lineno)

            # Extraer URLs
            for url in Patterns.URL.findall(line):
                url = url.rstrip(".,;)")
                url_counter[url] += 1
                url_first_line.setdefault(url, lineno)

        records: list[IoCRecord] = []
        dummy_id = 0

        for ip, freq in ip_counter.items():
            records.append(
                IoCRecord(
                    id=dummy_id,
                    batch_id=batch_id,
                    file_id=file_id,
                    ioc_type=IoCType.IP,
                    value=ip,
                    frequency=freq,
                    line_number=ip_first_line.get(ip, 0),
                    filename=filename,
                )
            )
        for email, freq in email_counter.items():
            records.append(
                IoCRecord(
                    id=dummy_id,
                    batch_id=batch_id,
                    file_id=file_id,
                    ioc_type=IoCType.EMAIL,
                    value=email,
                    frequency=freq,
                    line_number=email_first_line.get(email, 0),
                    filename=filename,
                )
            )
        for url, freq in url_counter.items():
            records.append(
                IoCRecord(
                    id=dummy_id,
                    batch_id=batch_id,
                    file_id=file_id,
                    ioc_type=IoCType.URL,
                    value=url,
                    frequency=freq,
                    line_number=url_first_line.get(url, 0),
                    filename=filename,
                )
            )

        logger.debug(
            f"[{filename}] IoCs: {len(ip_counter)} IPs, "
            f"{len(email_counter)} Emails, {len(url_counter)} URLs"
        )
        return records
