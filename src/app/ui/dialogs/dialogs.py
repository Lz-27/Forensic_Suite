"""
Forensic Suite SOC — Diálogos
===============================
Exportación de entregables y detalle de evidencia. Mismo lenguaje de
instrumento: encabezado técnico, filas capilares y acciones claras.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
)

from app.core.logger import get_logger
from app.ui.components.widgets import HDivider, Panel, set_button_icon
from app.ui.themes import tokens
from app.ui.themes.tokens import body, display, micro, mono

logger = get_logger("ui.dialogs")


def _dialog_header(title: str, description: str, overline: str) -> QVBoxLayout:
    col = QVBoxLayout()
    col.setSpacing(4)

    over = QLabel(overline.upper())
    over.setObjectName("pageBreadcrumb")
    over.setFont(micro(7))
    col.addWidget(over)

    t = QLabel(title)
    t.setObjectName("pageTitle")
    t.setFont(display(17))
    col.addWidget(t)

    if description:
        d = QLabel(description)
        d.setObjectName("pageDescription")
        d.setFont(body(9))
        d.setWordWrap(True)
        col.addWidget(d)

    col.addSpacing(10)
    col.addWidget(HDivider())
    return col


class ExportDialog(QDialog):
    """Exportación selectiva de los cuatro entregables del laboratorio."""

    def __init__(self, batch_id: int, parent=None):
        super().__init__(parent)
        self.batch_id = batch_id
        self.setWindowTitle("Exportar entregables")
        self.setMinimumWidth(540)
        self.setModal(True)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 22)
        layout.setSpacing(14)
        layout.addLayout(
            _dialog_header(
                "Exportar entregables",
                f"Lote #{self.batch_id} · seleccione los archivos que desea generar.",
                "SALIDA / CSV",
            )
        )

        deliverables = Panel("Entregables", "4 DISPONIBLES")
        self.cb_inventory = QCheckBox("inventario.csv  —  inventario completo de archivos")
        self.cb_iocs = QCheckBox("indicadores.txt  —  IPs, correos y URLs extraídos")
        self.cb_alerts = QCheckBox("alertas.csv  —  eventos de seguridad detectados")
        self.cb_hashes = QCheckBox("manifiesto_hashes.csv  —  firmas SHA-256")
        for cb in (self.cb_inventory, self.cb_iocs, self.cb_alerts, self.cb_hashes):
            cb.setChecked(True)
            cb.setFont(body(9))
            deliverables.body.addWidget(cb)
        layout.addWidget(deliverables)

        out = Panel("Directorio de salida", "DESTINO")
        row = QHBoxLayout()
        row.setSpacing(8)
        from app.core.config import config

        self.out_dir_label = QLabel(str(config.DEFAULT_EXPORT_PATH))
        self.out_dir_label.setObjectName("monoText")
        self.out_dir_label.setFont(mono(8))
        self.out_dir_label.setWordWrap(True)
        row.addWidget(self.out_dir_label, 1)

        browse_btn = QPushButton("Cambiar")
        browse_btn.setFixedHeight(34)
        set_button_icon(browse_btn, "folder_open", 15)
        browse_btn.clicked.connect(self._browse_dir)
        row.addWidget(browse_btn)
        out.body.addLayout(row)
        layout.addWidget(out)

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        self.result_label.setFont(body(9))
        self.result_label.setVisible(False)
        layout.addWidget(self.result_label)

        actions = QHBoxLayout()
        actions.addStretch()
        cancel_btn = QPushButton("Cancelar")
        cancel_btn.setMinimumHeight(38)
        cancel_btn.clicked.connect(self.reject)
        actions.addWidget(cancel_btn)

        export_btn = QPushButton("Exportar selección")
        export_btn.setObjectName("primaryBtn")
        export_btn.setMinimumHeight(38)
        export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        set_button_icon(export_btn, "export", 16, tokens.palette()["accent_ink"])
        export_btn.clicked.connect(self._do_export)
        actions.addWidget(export_btn)
        layout.addLayout(actions)

    def _browse_dir(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Directorio de salida")
        if directory:
            self.out_dir_label.setText(directory)

    def _do_export(self) -> None:
        from app.repositories.analysis_repositories import (
            AlertRepository,
            BatchRepository,
            HashRepository,
            InventoryRepository,
            IoCRepository,
        )
        from app.services.export_service import ExportService

        batch = BatchRepository().get_by_id(self.batch_id)
        if not batch:
            self._show_result("bad", "Lote de análisis no encontrado.")
            return

        out_dir = Path(self.out_dir_label.text())
        service = ExportService(out_dir)

        files = (
            InventoryRepository().get_by_batch(self.batch_id)
            if self.cb_inventory.isChecked()
            else []
        )
        iocs = IoCRepository().get_by_batch(self.batch_id) if self.cb_iocs.isChecked() else []
        alerts = AlertRepository().get_by_batch(self.batch_id) if self.cb_alerts.isChecked() else []
        hashes = HashRepository().get_by_batch(self.batch_id) if self.cb_hashes.isChecked() else []

        exported: list[str] = []
        ts = batch.analysis_date.strftime("%Y%m%d_%H%M%S")
        if files:
            exported.append(service.export_inventory(files, ts).name)
        if iocs:
            exported.append(service.export_iocs(iocs, ts).name)
        if alerts:
            exported.append(service.export_alerts(alerts, ts).name)
        if hashes:
            exported.append(service.export_hashes(hashes, ts).name)

        if exported:
            self._show_result(
                "ok",
                f"Se generaron {len(exported)} archivo(s):\n"
                + "\n".join(f"  ·  {name}" for name in exported)
                + f"\n\nDestino: {out_dir}",
            )
        else:
            self._show_result("warn", "Seleccione al menos un entregable.")

    def _show_result(self, kind: str, message: str) -> None:
        color = {
            "ok": tokens.palette()["accent"],
            "warn": tokens.palette()["amber"],
            "bad": tokens.palette()["danger"],
        }.get(kind, tokens.palette()["text_2"])
        self.result_label.setStyleSheet(f"color: {color}; background: transparent;")
        self.result_label.setText(message)
        self.result_label.setVisible(True)


class FileDetailDialog(QDialog):
    """Detalle de una evidencia: metadatos y previsualización resaltada."""

    def __init__(self, file_id: int, batch_id: int, parent=None):
        super().__init__(parent)
        self.file_id = file_id
        self.batch_id = batch_id
        self.setWindowTitle("Detalle de evidencia")
        self.setMinimumSize(860, 640)
        self.setModal(True)
        self._build_ui()
        self._load_data()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)

        self._header = _dialog_header(
            "Detalle de evidencia",
            "Metadatos del archivo y previsualización del contenido analizado.",
            "EVIDENCIA / ARCHIVO",
        )
        layout.addLayout(self._header)

        meta = Panel("Metadatos", "REGISTRO")
        self.meta_text = QLabel("")
        self.meta_text.setWordWrap(True)
        self.meta_text.setObjectName("monoText")
        self.meta_text.setFont(mono(8))
        self.meta_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        meta.body.addWidget(self.meta_text)
        layout.addWidget(meta)

        content_head = QHBoxLayout()
        cap = QLabel("Previsualización del contenido")
        cap.setObjectName("sectionTitle")
        cap.setFont(micro(8))
        content_head.addWidget(cap)
        content_head.addStretch()
        self._hint = QLabel("IPs · correos · URLs resaltados")
        self._hint.setObjectName("pageBreadcrumb")
        self._hint.setFont(mono(7))
        content_head.addWidget(self._hint)
        layout.addLayout(content_head)

        self.content_area = QTextEdit()
        self.content_area.setReadOnly(True)
        self.content_area.setObjectName("logConsole")
        self.content_area.setMinimumHeight(300)
        self.content_area.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        layout.addWidget(self.content_area, 1)

        actions = QHBoxLayout()
        actions.addStretch()
        close_btn = QPushButton("Cerrar")
        close_btn.setMinimumHeight(36)
        close_btn.clicked.connect(self.accept)
        actions.addWidget(close_btn)
        layout.addLayout(actions)

    def _load_data(self) -> None:
        from app.core.config import config
        from app.core.constants import Patterns
        from app.repositories.analysis_repositories import InventoryRepository

        files = InventoryRepository().get_by_batch(self.batch_id)
        target = next((f for f in files if f.id == self.file_id), None)
        if not target:
            self.meta_text.setText("Archivo no encontrado en el lote.")
            return

        self.setWindowTitle(target.filename)
        self.meta_text.setText(
            f"ARCHIVO      {target.filename}\n"
            f"RUTA         {target.relative_path}\n"
            f"EXTENSIÓN    {target.extension or '—'}      TAMAÑO  {target.size_human}\n"
            f"MODIFICADO   {target.modified_date}\n"
            f"SHA-256      {target.hash_sha256}"
        )

        full_path = config.DEFAULT_EVIDENCE_PATH / target.relative_path
        if not full_path.exists():
            self.content_area.setPlainText(f"Archivo no encontrado en disco: {full_path}")
            return

        try:
            raw = full_path.read_text(encoding="utf-8", errors="replace")[:50000]
            import html

            p = tokens.palette()
            raw_html = html.escape(raw)
            raw_html = Patterns.IP_V4.sub(
                rf'<span style="color:{p["amber"]};font-weight:600;">\g<0></span>',
                raw_html,
            )
            raw_html = Patterns.EMAIL.sub(
                rf'<span style="color:{p["accent"]};font-weight:600;">\g<0></span>',
                raw_html,
            )
            raw_html = Patterns.URL.sub(
                rf'<span style="color:{p["info"]};text-decoration:underline;">\g<0></span>',
                raw_html,
            )
            self.content_area.setHtml(
                f'<pre style="font-family:Cascadia Mono,Consolas,monospace;'
                f'font-size:11px;color:{p["text"]};">{raw_html}</pre>'
            )
            self._hint.setText(f"IPs · correos · URLs resaltados  ·  {len(raw):,} caracteres")
        except Exception as exc:
            self.content_area.setPlainText(f"No se pudo leer el archivo: {exc}")
