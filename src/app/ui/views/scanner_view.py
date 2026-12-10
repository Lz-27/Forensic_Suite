"""
Forensic Suite SOC — Módulo de ingesta
========================================
Selección de evidencia, ejecución del pipeline y consola en tiempo real.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.logger import get_logger
from app.ui.components.icons import icon
from app.ui.components.widgets import (
    LogConsole,
    MetricCell,
    MetricStrip,
    PageHeader,
    Panel,
    make_icon_button,
    set_button_icon,
)
from app.ui.themes import tokens
from app.ui.themes.tokens import body, display, mono
from app.workers.scan_worker import ScanWorker

logger = get_logger("ui.scanner")


class ScannerView(QWidget):
    """
    Vista de escaneo con progreso en vivo.

    Signals:
        scan_completed(int): batch_id del análisis finalizado
    """

    scan_completed = pyqtSignal(int)

    def __init__(self, user_id: int = 1, parent=None):
        super().__init__(parent)
        self.user_id = user_id
        self.setObjectName("contentArea")
        self._worker: ScanWorker | None = None
        self._build_ui()

    # ── Construcción ─────────────────────────────────────────────────────────
    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        self._state_chip = QLabel("EN ESPERA")
        self._state_chip.setObjectName("batchChip")
        self._state_chip.setFixedHeight(28)
        self._state_chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._state_chip.setFont(mono(8))
        self._state_chip.setProperty("active", False)

        header = PageHeader(
            "Ingesta de evidencias",
            "Seleccione la carpeta del lote y ejecute el pipeline forense.",
            "INICIO / OPERACIÓN / ESCANEO",
        )
        header.add_action(self._state_chip)
        layout.addWidget(header)

        layout.addWidget(self._build_origin())
        layout.addWidget(self._build_progress())
        layout.addWidget(self._build_log(), 1)

    def _build_origin(self) -> QWidget:
        panel = Panel("Origen de la evidencia", "CARPETA")

        path_row = QHBoxLayout()
        path_row.setSpacing(8)

        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Seleccione la carpeta de evidencias…")
        self.path_input.setMinimumHeight(40)
        from app.core.config import config

        self.path_input.setText(str(config.DEFAULT_EVIDENCE_PATH))
        self.path_input.setCursorPosition(0)
        self.path_input.setToolTip(str(config.DEFAULT_EVIDENCE_PATH))
        self.path_input.addAction(
            icon("folder", tokens.palette()["text_3"], 16),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        path_row.addWidget(self.path_input, 1)

        self._browse_btn = make_icon_button("folder_open", "Examinar carpeta", 40, 18)
        self._browse_btn.clicked.connect(self._browse_folder)
        path_row.addWidget(self._browse_btn)

        self.scan_btn = QPushButton("Iniciar análisis")
        self.scan_btn.setObjectName("primaryBtn")
        self.scan_btn.setMinimumHeight(40)
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.setFont(display(9, QFont.Weight.DemiBold, 0.3))
        set_button_icon(self.scan_btn, "play", 15, tokens.palette()["accent_ink"])
        self.scan_btn.clicked.connect(self._start_scan)
        path_row.addWidget(self.scan_btn)

        self.cancel_btn = QPushButton("Cancelar")
        self.cancel_btn.setObjectName("dangerBtn")
        self.cancel_btn.setMinimumHeight(40)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_scan)
        path_row.addWidget(self.cancel_btn)

        panel.body.addLayout(path_row)

        self.folder_info = QLabel("Ruta por defecto del laboratorio.")
        self.folder_info.setObjectName("pageBreadcrumb")
        self.folder_info.setFont(mono(8))
        panel.body.addWidget(self.folder_info)
        return panel

    def _build_progress(self) -> QWidget:
        self._progress_panel = Panel("Progreso del análisis", "EN VIVO")

        self.state_label = QLabel("Listo para escanear.")
        self.state_label.setObjectName("pageDescription")
        self.state_label.setFont(body(9))
        self._progress_panel.body.addWidget(self.state_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(6)
        self._progress_panel.body.addWidget(self.progress_bar)

        self.progress_label = QLabel("0 / 0 archivos procesados")
        self.progress_label.setObjectName("pageBreadcrumb")
        self.progress_label.setFont(mono(8))
        self._progress_panel.body.addWidget(self.progress_label)

        metrics = MetricStrip()
        self.kpi_processed = MetricCell("Procesados", "0", "archivos", first=True)
        self.kpi_iocs_found = MetricCell("IoCs encontrados", "0", "indicadores")
        self.kpi_alerts_found = MetricCell("Alertas", "0", "eventos SIEM", "critical")
        for cell in (self.kpi_processed, self.kpi_iocs_found, self.kpi_alerts_found):
            metrics.add_metric(cell)
        self._progress_panel.body.addWidget(metrics)
        return self._progress_panel

    def _build_log(self) -> QWidget:
        panel = Panel("Consola de ejecución", "TIEMPO REAL")
        clear_btn = make_icon_button("trash", "Limpiar consola", 28, 15)
        clear_btn.clicked.connect(lambda: self.log_console.clear_logs())
        panel.add_header_widget(clear_btn)

        self.log_console = LogConsole()
        self.log_console.setMinimumHeight(150)
        self.log_console.append_log(
            "Consola lista. Seleccione una carpeta y ejecute el análisis.", "INFO"
        )
        panel.body.addWidget(self.log_console, 1)
        return panel

    # ── Comportamiento ───────────────────────────────────────────────────────
    def _set_state(self, text: str, active: bool = False, error: bool = False) -> None:
        p = tokens.palette()
        self._state_chip.setText(text)
        self._state_chip.setProperty("active", active)
        self._state_chip.setStyleSheet(
            f"color: {p['danger'] if error else (p['accent'] if active else p['text_3'])};"
        )
        self._state_chip.style().unpolish(self._state_chip)
        self._state_chip.style().polish(self._state_chip)

    def _browse_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self,
            "Seleccionar carpeta de evidencias",
            self.path_input.text(),
        )
        if folder:
            self.path_input.setText(folder)
            self.path_input.setCursorPosition(0)
            self.path_input.setToolTip(folder)
            path = Path(folder)
            file_count = sum(1 for f in path.rglob("*") if f.is_file())
            self.folder_info.setText(f"{path.name}  ·  {file_count} archivo(s)  ·  {path}")

    def _start_scan(self) -> None:
        folder_str = self.path_input.text().strip()
        if not folder_str:
            self.log_console.append_log("Seleccione una carpeta de evidencias primero.", "WARN")
            return

        folder = Path(folder_str)
        if not folder.exists():
            self.log_console.append_log(f"Carpeta no encontrada: {folder}", "ERROR")
            return

        self.log_console.clear_logs()
        self.log_console.append_log(f"Iniciando análisis forense en: {folder}", "INFO")
        self._set_state("EJECUTANDO", active=True)
        self.state_label.setText(f"Analizando {folder.name}…")
        self.state_label.setStyleSheet(f"color: {tokens.palette()['accent']};")

        self.kpi_processed.set_value("0")
        self.kpi_iocs_found.set_value("0")
        self.kpi_alerts_found.set_value("0")
        self.progress_bar.setValue(0)
        self.progress_label.setText("Preparando el lote…")

        self._worker = ScanWorker(folder, self.user_id)
        self._worker.progress.connect(self._on_progress)
        self._worker.log_message.connect(self._on_log)
        self._worker.file_scanned.connect(self._on_file_scanned)
        self._worker.completed.connect(self._on_completed)
        self._worker.error.connect(self._on_error)

        self.scan_btn.setEnabled(False)
        self._browse_btn.setEnabled(False)
        self.path_input.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self._worker.start()

    def _cancel_scan(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.cancel()
            self.log_console.append_log("Cancelación solicitada.", "WARN")
        self._set_state("CANCELADO")
        self.state_label.setText("Análisis cancelado por el usuario.")
        self.scan_btn.setEnabled(True)
        self._browse_btn.setEnabled(True)
        self.path_input.setEnabled(True)
        self.cancel_btn.setEnabled(False)

    def _on_progress(self, current: int, total: int, message: str) -> None:
        pct = int((current / total) * 100) if total > 0 else 0
        self.progress_bar.setValue(pct)
        self.progress_label.setText(f"{current} / {total} archivos  ·  {message}")
        self.kpi_processed.set_value(f"{current:,}")

    def _on_log(self, message: str, level: str) -> None:
        self.log_console.append_log(message, level)
        if "IoCs" in message and "alertas" in message:
            try:
                parts = message.replace("—", "-").split("-")
                for part in parts:
                    if "IoCs" in part:
                        self.kpi_iocs_found.set_value(part.strip().split()[0])
                    if "alertas" in part:
                        self.kpi_alerts_found.set_value(part.strip().split()[0])
            except Exception:
                logger.debug("No se pudieron extraer métricas del mensaje: %s", message)

    def _on_file_scanned(self, filename: str) -> None:
        pass

    def _on_completed(self, batch_id: int) -> None:
        self.progress_bar.setValue(100)
        self._set_state("COMPLETADO", active=True)
        self.state_label.setText(f"Análisis completado. Lote #{batch_id} listo.")
        self.state_label.setStyleSheet(f"color: {tokens.palette()['accent']};")
        self.log_console.append_log(f"Análisis #{batch_id} completado correctamente.", "SUCCESS")
        self.scan_btn.setEnabled(True)
        self._browse_btn.setEnabled(True)
        self.path_input.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.scan_completed.emit(batch_id)

    def _on_error(self, error_msg: str) -> None:
        self._set_state("ERROR", error=True)
        self.state_label.setText("El análisis no pudo completarse.")
        self.state_label.setStyleSheet(f"color: {tokens.palette()['danger']};")
        self.log_console.append_log(f"Error: {error_msg}", "ERROR")
        self.scan_btn.setEnabled(True)
        self._browse_btn.setEnabled(True)
        self.path_input.setEnabled(True)
        self.cancel_btn.setEnabled(False)

    def set_user_id(self, user_id: int) -> None:
        self.user_id = user_id
