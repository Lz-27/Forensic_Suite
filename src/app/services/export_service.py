"""
Forensic Suite SOC — Servicio de Exportación
=============================================
Genera los 4 entregables obligatorios del laboratorio forense.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

from app.core.config import config
from app.core.constants import IoCType
from app.core.logger import get_logger
from app.models.alert import AlertEvent
from app.models.analysis import AnalysisBatch, FileInventory
from app.models.integrity import HashRecord
from app.models.ioc import IoCRecord

logger = get_logger("services.export_service")


class ExportService:
    """Genera los 4 archivos de salida obligatorios del laboratorio."""

    def __init__(self, export_dir: Path = config.DEFAULT_EXPORT_PATH):
        self.export_dir = export_dir
        self.export_dir.mkdir(parents=True, exist_ok=True)

    def export_all(
        self,
        files: list[FileInventory],
        iocs: list[IoCRecord],
        alerts: list[AlertEvent],
        hashes: list[HashRecord],
        batch: AnalysisBatch,
    ) -> dict[str, Path]:
        """
        Exporta todos los entregables de un lote de análisis.

        Returns:
            Diccionario con rutas de los archivos generados.
        """
        timestamp = batch.analysis_date.strftime("%Y%m%d_%H%M%S")
        results = {}

        results["inventario"] = self.export_inventory(files, timestamp)
        results["indicadores"] = self.export_iocs(iocs, timestamp)
        results["alertas"] = self.export_alerts(alerts, timestamp)
        results["hashes"] = self.export_hashes(hashes, timestamp)

        logger.info(f"Exportación completada: {len(results)} archivos generados")
        return results

    def export_inventory(self, files: list[FileInventory], timestamp: str = "") -> Path:
        """
        Salida 1: inventario.csv — nombre, extensión, tamaño, fecha.
        """
        suffix = f"_{timestamp}" if timestamp else ""
        out = self.export_dir / f"inventario{suffix}.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "nombre_archivo",
                    "ruta_relativa",
                    "extension",
                    "tamano_bytes",
                    "tamano_legible",
                    "fecha_modificacion",
                    "hash_sha256",
                ]
            )
            for fi in files:
                writer.writerow(
                    [
                        fi.filename,
                        fi.relative_path,
                        fi.extension,
                        fi.size_bytes,
                        fi.size_human,
                        fi.modified_date.isoformat() if fi.modified_date else "",
                        fi.hash_sha256,
                    ]
                )
        logger.info(f"inventario.csv generado: {out}")
        return out

    def export_iocs(self, iocs: list[IoCRecord], timestamp: str = "") -> Path:
        """
        Salida 2: indicadores.txt — IPs, correos, URLs con frecuencia.
        """
        suffix = f"_{timestamp}" if timestamp else ""
        out = self.export_dir / f"indicadores{suffix}.txt"
        ips = [i for i in iocs if i.ioc_type == IoCType.IP]
        emails = [i for i in iocs if i.ioc_type == IoCType.EMAIL]
        urls = [i for i in iocs if i.ioc_type == IoCType.URL]

        with open(out, "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n")
            f.write(" FORENSIC SUITE SOC — INDICADORES DE COMPROMISO (IoCs)\n")
            f.write(f" Generado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 60 + "\n\n")

            f.write(f"[DIRECCIONES IP] — Total únicos: {len(ips)}\n")
            f.write("-" * 40 + "\n")
            for ip in sorted(ips, key=lambda x: x.frequency, reverse=True):
                f.write(
                    f"  {ip.value:<20} freq={ip.frequency:>4}  "
                    f"archivo={ip.filename}  linea={ip.line_number}\n"
                )

            f.write(f"\n[CORREOS ELECTRÓNICOS] — Total únicos: {len(emails)}\n")
            f.write("-" * 40 + "\n")
            for em in sorted(emails, key=lambda x: x.frequency, reverse=True):
                f.write(f"  {em.value:<40} freq={em.frequency:>4}  archivo={em.filename}\n")

            f.write(f"\n[URLs] — Total únicos: {len(urls)}\n")
            f.write("-" * 40 + "\n")
            for url in sorted(urls, key=lambda x: x.frequency, reverse=True):
                f.write(
                    f"  {url.value}\n"
                    f"    freq={url.frequency}  archivo={url.filename}"
                    f"  linea={url.line_number}\n"
                )

        logger.info(f"indicadores.txt generado: {out}")
        return out

    def export_alerts(self, alerts: list[AlertEvent], timestamp: str = "") -> Path:
        """
        Salida 3: alertas.csv — eventos relevantes con severidad.
        """
        suffix = f"_{timestamp}" if timestamp else ""
        out = self.export_dir / f"alertas{suffix}.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "archivo_origen",
                    "linea_numero",
                    "severidad",
                    "regla_id",
                    "regla_nombre",
                    "contenido_linea",
                    "timestamp_evento",
                ]
            )
            for a in sorted(alerts, key=lambda x: x.severity.value, reverse=True):
                writer.writerow(
                    [
                        a.filename,
                        a.line_number,
                        a.severity.value,
                        a.rule_id,
                        a.rule_name,
                        a.line_content[:200],
                        a.event_timestamp.isoformat() if a.event_timestamp else "",
                    ]
                )
        logger.info(f"alertas.csv generado: {out}")
        return out

    def export_hashes(self, hashes: list[HashRecord], timestamp: str = "") -> Path:
        """
        Salida 4: manifiesto_hashes.csv — SHA-256 de cada archivo.
        """
        suffix = f"_{timestamp}" if timestamp else ""
        out = self.export_dir / f"manifiesto_hashes{suffix}.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                ["nombre_archivo", "hash_sha256", "calculado_en", "estado_verificacion"]
            )
            for h in hashes:
                writer.writerow(
                    [h.filename, h.hash_sha256, h.calculated_at.isoformat(), h.verification_status]
                )
        logger.info(f"manifiesto_hashes.csv generado: {out}")
        return out
