"""
Forensic Suite SOC — Worker de Escaneo (QThread)
=================================================
Ejecuta el pipeline completo de análisis en un hilo separado.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from forensic_core.observability.events import (
    EventBus,
    OperationCompleted,
    OperationFailed,
    OperationStarted,
    ProgressEvent,
)
from PyQt6.QtCore import QThread, pyqtSignal

from app.core.constants import AnalysisStatus
from app.core.logger import get_logger
from app.models.integrity import HashRecord
from app.repositories.analysis_repositories import (
    AlertRepository,
    BatchRepository,
    HashRepository,
    InventoryRepository,
    IoCRepository,
)
from app.services.alert_engine import AlertEngine
from app.services.file_scanner import FileScanner
from app.services.hash_service import HashService
from app.services.ioc_extractor import IoCExtractor
from app.workers.progress_bridge import ProgressSignalBridge

logger = get_logger("workers.scan")


class ScanWorker(QThread):
    """
    Worker QThread que orquesta el pipeline completo de análisis forense.

    Signals:
        progress(int, int, str): (actual, total, mensaje)
        log_message(str, str): (mensaje, nivel)
        file_scanned(str): nombre del archivo procesado
        completed(int): ID del lote completado
        error(str): mensaje de error
    """

    progress = pyqtSignal(int, int, str)  # actual, total, mensaje
    log_message = pyqtSignal(str, str)  # mensaje, nivel (INFO/WARN/ERROR)
    file_scanned = pyqtSignal(str)  # nombre archivo
    completed = pyqtSignal(int)  # batch_id
    error = pyqtSignal(str)  # error message

    def __init__(
        self,
        folder_path: Path,
        user_id: int,
        parent=None,
        *,
        event_bus: EventBus | None = None,
    ):
        super().__init__(parent)
        self.folder_path = folder_path
        self.user_id = user_id
        self._cancelled = False

        # Bus de eventos del núcleo: la UI recibe el progreso mediante el puente
        # Qt, sin que el pipeline conozca PyQt.
        self.event_bus = event_bus or EventBus()
        self.bridge = ProgressSignalBridge(self.event_bus)
        self.bridge.progressChanged.connect(self._relay_progress)
        self.finished.connect(self.bridge.close)

        # Servicios
        self.scanner = FileScanner()
        self.ioc_extractor = IoCExtractor()
        self.alert_engine = AlertEngine()
        self.hash_service = HashService()

        # Repositorios
        self.batch_repo = BatchRepository()
        self.inv_repo = InventoryRepository()
        self.ioc_repo = IoCRepository()
        self.alert_repo = AlertRepository()
        self.hash_repo = HashRepository()

    def _relay_progress(self, current: int, total: int, message: str) -> None:
        """Reemite el progreso en el hilo de la UI con la señal histórica."""

        self.progress.emit(current, total, message)

    def _publish_progress(self, current: int, total: int, message: str) -> None:
        self.event_bus.publish(
            ProgressEvent(
                operation="scan",
                current=current,
                total=total,
                message=message,
            )
        )

    def cancel(self) -> None:
        """Solicita cancelación del escaneo en curso."""
        self._cancelled = True
        logger.info("Cancelación de escaneo solicitada")

    def run(self) -> None:
        """Pipeline principal de análisis."""
        try:
            # 1. Crear lote en BD
            batch_id = self.batch_repo.create(self.user_id, str(self.folder_path))
            self.log_message.emit(f"Lote #{batch_id} creado — Carpeta: {self.folder_path}", "INFO")

            # 2. Recolectar lista completa de archivos primero (para progreso total)
            self.log_message.emit("Indexando archivos...", "INFO")
            all_files = list(self.scanner.scan(self.folder_path, batch_id))
            total = len(all_files)

            if total == 0:
                self.log_message.emit("⚠ No se encontraron archivos en la carpeta", "WARN")
                self.batch_repo.update_stats(batch_id, 0, 0, 0, AnalysisStatus.COMPLETED)
                self.event_bus.publish(
                    OperationCompleted(
                        operation="scan",
                        result=batch_id,
                        message="Sin archivos para analizar",
                    )
                )
                self.completed.emit(batch_id)
                return

            self.log_message.emit(f"Encontrados {total} archivos para analizar", "INFO")
            self.event_bus.publish(
                OperationStarted(
                    operation="scan",
                    total=total,
                    message=f"Analizando {total} archivos",
                )
            )

            all_iocs = []
            all_alerts = []
            all_hashes = []

            # 3. Procesar cada archivo
            for idx, file_inv in enumerate(all_files, start=1):
                if self._cancelled:
                    self.log_message.emit("⚠ Escaneo cancelado por el usuario", "WARN")
                    self.batch_repo.update_stats(
                        batch_id, idx, len(all_iocs), len(all_alerts), AnalysisStatus.FAILED
                    )
                    self.event_bus.publish(
                        OperationFailed(
                            operation="scan",
                            error="cancelled",
                            message="Escaneo cancelado por el usuario",
                        )
                    )
                    return

                # Insertar en inventario y obtener ID
                file_id = self.inv_repo.insert_one(file_inv)
                file_inv.id = file_id

                full_path = self.folder_path / file_inv.relative_path

                # Calcular hash SHA-256
                hash_value = self.hash_service.calculate_sha256(full_path)
                self.inv_repo.update_hash(file_id, hash_value)
                file_inv.hash_sha256 = hash_value

                # Registrar hash de integridad
                all_hashes.append(
                    HashRecord(
                        id=0,
                        batch_id=batch_id,
                        file_id=file_id,
                        hash_sha256=hash_value,
                        calculated_at=datetime.now(),
                        filename=file_inv.filename,
                    )
                )

                # Analizar contenido de texto
                if self.scanner.is_text_file(full_path):
                    lines = self.scanner.read_lines(full_path)
                    if lines:
                        # Extraer IoCs
                        iocs = self.ioc_extractor.extract_from_lines(
                            lines, file_id, batch_id, file_inv.filename
                        )
                        all_iocs.extend(iocs)
                        if iocs:
                            self.ioc_repo.bulk_insert(iocs)

                        # Evaluar alertas SIEM
                        alerts = self.alert_engine.evaluate_lines(
                            lines, file_id, batch_id, file_inv.filename
                        )
                        all_alerts.extend(alerts)
                        if alerts:
                            self.alert_repo.bulk_insert(alerts)

                # Insertar hash
                if all_hashes:
                    self.hash_repo.bulk_insert([all_hashes[-1]])
                    all_hashes = all_hashes[:-1]  # Ya guardado

                # Emitir progreso
                msg = f"[{idx}/{total}] {file_inv.filename}"
                self._publish_progress(idx, total, msg)
                self.file_scanned.emit(file_inv.filename)

                if idx % 10 == 0 or idx == total:
                    self.log_message.emit(
                        f"Progreso: {idx}/{total} archivos — "
                        f"{len(all_iocs)} IoCs — {len(all_alerts)} alertas",
                        "INFO",
                    )

            # 4. Actualizar estadísticas finales
            self.batch_repo.update_stats(
                batch_id, total, len(all_iocs), len(all_alerts), AnalysisStatus.COMPLETED
            )
            self.log_message.emit(
                f"✓ Análisis completado: {total} archivos, "
                f"{len(all_iocs)} IoCs, {len(all_alerts)} alertas",
                "INFO",
            )
            self.event_bus.publish(
                OperationCompleted(
                    operation="scan",
                    result=batch_id,
                    message=f"{total} archivos, {len(all_iocs)} IoCs, {len(all_alerts)} alertas",
                )
            )
            self.completed.emit(batch_id)

        except Exception as e:
            logger.exception(f"Error en ScanWorker: {e}")
            self.event_bus.publish(
                OperationFailed(
                    operation="scan",
                    error=str(e),
                    error_type=type(e).__name__,
                    message="Error en el escaneo",
                )
            )
            self.error.emit(str(e))
