"""
Forensic Suite SOC — Módulos de evidencia
===========================================
Inventario, IoCs, alertas SIEM, integridad y ficha del proyecto. Todos
comparten encabezado editorial, tablas densas y estados vacíos honestos.
"""

from __future__ import annotations

import re
from typing import ClassVar

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.constants import IoCType
from app.core.logger import get_logger
from app.ui.components.icons import icon
from app.ui.components.widgets import (
    EmptyState,
    MetricCell,
    MetricStrip,
    PageHeader,
    Panel,
    make_icon_button,
    set_button_icon,
)
from app.ui.themes import tokens
from app.ui.themes.tokens import body, display, micro, mono

logger = get_logger("ui.views")


# ─── Utilidades compartidas ───────────────────────────────────────────────────


def _style_table(
    table: QTableWidget, stretch_col: int = 0, content_cols: tuple[int, ...] = ()
) -> None:
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.setWordWrap(False)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(34)
    table.horizontalHeader().setHighlightSections(False)
    table.horizontalHeader().setDefaultAlignment(
        Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
    )
    table.horizontalHeader().setFixedHeight(34)
    table.horizontalHeader().setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    for col in content_cols:
        table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)


def _count_chip(text: str = "0") -> QLabel:
    chip = QLabel(text)
    chip.setObjectName("batchChip")
    chip.setFixedHeight(28)
    chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
    chip.setFont(mono(8))
    return chip


# ─── INVENTARIO ───────────────────────────────────────────────────────────────


class InventoryView(QWidget):
    """Explorador del inventario de archivos analizados."""

    file_selected = pyqtSignal(int)

    COLUMNS: ClassVar[list[str]] = [
        "Nombre",
        "Extensión",
        "Tamaño",
        "Fecha de modificación",
        "SHA-256",
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._current_batch_id: int | None = None
        self._all_data: list = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        self._count = _count_chip("0 ARCHIVOS")
        header = PageHeader(
            "Inventario de evidencia",
            "Cada archivo del lote con su ruta, tamaño y huella SHA-256.",
            "INICIO / EVIDENCIA / INVENTARIO",
        )
        header.add_action(self._count)
        layout.addWidget(header)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_empty())
        self._stack.addWidget(self._build_content())
        layout.addWidget(self._stack, 1)

    def _build_empty(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(
            EmptyState(
                "folder",
                "Sin inventario cargado",
                "Ejecute un análisis en el módulo Escaneo. El inventario se llena "
                "automáticamente al terminar el lote.",
            )
        )
        return page

    def _build_content(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        controls = QHBoxLayout()
        controls.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar por nombre o extensión…")
        self.search_input.setMinimumHeight(38)
        self.search_input.setClearButtonEnabled(True)
        self.search_input.addAction(
            icon("search", tokens.palette()["text_3"], 16),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        self.search_input.textChanged.connect(self._filter_table)
        controls.addWidget(self.search_input, 1)

        self.ext_filter = QComboBox()
        self.ext_filter.addItem("Todas las extensiones")
        self.ext_filter.setMinimumHeight(38)
        self.ext_filter.currentTextChanged.connect(self._filter_table)
        controls.addWidget(self.ext_filter)

        lay.addLayout(controls)

        self.table = QTableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        _style_table(self.table, stretch_col=0, content_cols=(2, 3, 4))
        self.table.setSortingEnabled(True)
        self.table.doubleClicked.connect(self._on_double_click)
        lay.addWidget(self.table, 1)

        hint = QLabel("Doble clic en una fila para previsualizar el contenido del archivo.")
        hint.setObjectName("pageBreadcrumb")
        hint.setFont(body(8))
        lay.addWidget(hint)
        return page

    def load_batch(self, batch_id: int) -> None:
        from app.repositories.analysis_repositories import InventoryRepository

        self._current_batch_id = batch_id
        files = InventoryRepository().get_by_batch(batch_id)
        self._all_data = files
        self._populate_table(files)

        exts = sorted({f.extension for f in files if f.extension})
        self.ext_filter.blockSignals(True)
        self.ext_filter.clear()
        self.ext_filter.addItem("Todas las extensiones")
        self.ext_filter.addItems(exts)
        self.ext_filter.blockSignals(False)

        self._count.setText(f"{len(files)} ARCHIVOS")
        self._stack.setCurrentIndex(1)

    def _populate_table(self, files) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(files))
        muted = tokens.palette()["text_3"]
        for row, f in enumerate(files):
            name = QTableWidgetItem(f.filename)
            name.setData(Qt.ItemDataRole.UserRole, f.id)
            self.table.setItem(row, 0, name)

            ext = QTableWidgetItem(f.extension or "—")
            ext.setFont(mono(8))
            self.table.setItem(row, 1, ext)

            size = QTableWidgetItem(f.size_human)
            size.setFont(mono(8))
            size.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.table.setItem(row, 2, size)

            mod = f.modified_date.strftime("%Y-%m-%d  %H:%M") if f.modified_date else "—"
            date_item = QTableWidgetItem(mod)
            date_item.setFont(mono(8))
            date_item.setForeground(QColor(tokens.palette()["text_2"]))
            self.table.setItem(row, 3, date_item)

            hash_item = QTableWidgetItem((f.hash_sha256[:18] + "…") if f.hash_sha256 else "—")
            hash_item.setFont(mono(8))
            hash_item.setForeground(QColor(muted))
            hash_item.setToolTip(f.hash_sha256 or "Sin hash")
            self.table.setItem(row, 4, hash_item)
        self.table.setSortingEnabled(True)
        self._count.setText(f"{len(files)} ARCHIVOS")

    def _filter_table(self) -> None:
        query = self.search_input.text().lower().strip()
        ext = self.ext_filter.currentText()
        filtered = [
            f
            for f in self._all_data
            if (query in f.filename.lower() or query in (f.extension or "").lower())
            and (ext == "Todas las extensiones" or f.extension == ext)
        ]
        self._populate_table(filtered)

    def _on_double_click(self, index) -> None:
        item = self.table.item(index.row(), 0)
        if item:
            file_id = item.data(Qt.ItemDataRole.UserRole)
            if file_id:
                self.file_selected.emit(file_id)


# ─── IoCs ─────────────────────────────────────────────────────────────────────


class IoCView(QWidget):
    """Inspector de indicadores de compromiso, agrupados por tipo."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        header = PageHeader(
            "Indicadores de compromiso",
            "Direcciones, correos y URLs extraídos del contenido analizado.",
            "INICIO / EVIDENCIA / IoCs",
        )
        layout.addWidget(header)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_empty())
        self._stack.addWidget(self._build_content())
        layout.addWidget(self._stack, 1)

    def _build_empty(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(
            EmptyState(
                "target",
                "Sin indicadores todavía",
                "Los IoCs se extraen automáticamente al ejecutar un análisis sobre "
                "la carpeta de evidencias.",
            )
        )
        return page

    def _build_content(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        self._stats = MetricStrip()
        self.m_ips = MetricCell("Direcciones IP", "0", "indicadores de red", first=True)
        self.m_emails = MetricCell("Correos", "0", "direcciones de contacto")
        self.m_urls = MetricCell("URLs", "0", "recursos referenciados")
        for cell in (self.m_ips, self.m_emails, self.m_urls):
            self._stats.add_metric(cell)
        # Compatibilidad con nombres previos.
        self.lbl_ips, self.lbl_emails, self.lbl_urls = (self.m_ips, self.m_emails, self.m_urls)
        lay.addWidget(self._stats)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setUsesScrollButtons(False)

        self.ip_table = self._make_ioc_table(["Dirección IP", "Apariciones", "Archivo", "Línea"])
        self.tabs.addTab(self.ip_table, "Direcciones IP")

        self.email_table = self._make_ioc_table(["Correo electrónico", "Apariciones", "Archivo"])
        self.tabs.addTab(self.email_table, "Correos")

        self.url_table = self._make_ioc_table(["URL", "Apariciones", "Archivo", "Línea"])
        self.tabs.addTab(self.url_table, "URLs")

        lay.addWidget(self.tabs, 1)
        return page

    def _make_ioc_table(self, headers: list[str]) -> QTableWidget:
        table = QTableWidget()
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        _style_table(table, stretch_col=0, content_cols=tuple(range(1, len(headers))))
        table.setSortingEnabled(True)
        return table

    def load_batch(self, batch_id: int) -> None:
        from app.repositories.analysis_repositories import IoCRepository

        repo = IoCRepository()
        ips = repo.get_by_batch(batch_id, IoCType.IP)
        emails = repo.get_by_batch(batch_id, IoCType.EMAIL)
        urls = repo.get_by_batch(batch_id, IoCType.URL)

        self.m_ips.set_value(f"{len(ips):,}")
        self.m_emails.set_value(f"{len(emails):,}")
        self.m_urls.set_value(f"{len(urls):,}")

        self._fill_table(self.ip_table, ips, ["value", "frequency", "filename", "line_number"])
        self._fill_table(self.email_table, emails, ["value", "frequency", "filename"])
        self._fill_table(self.url_table, urls, ["value", "frequency", "filename", "line_number"])

        self.tabs.setTabText(0, f"Direcciones IP  ·  {len(ips)}")
        self.tabs.setTabText(1, f"Correos  ·  {len(emails)}")
        self.tabs.setTabText(2, f"URLs  ·  {len(urls)}")
        self._stack.setCurrentIndex(1)

    def _fill_table(self, table: QTableWidget, records, fields: list[str]) -> None:
        table.setSortingEnabled(False)
        table.setRowCount(len(records))
        muted = tokens.palette()["text_2"]
        for row, r in enumerate(records):
            for col, field in enumerate(fields):
                val = str(getattr(r, field, ""))
                item = QTableWidgetItem(val)
                if field in ("value",):
                    item.setFont(mono(9))
                elif field in ("frequency", "line_number"):
                    item.setFont(mono(8))
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
                    )
                    item.setForeground(QColor(muted))
                else:
                    item.setFont(body(9))
                    item.setForeground(QColor(muted))
                table.setItem(row, col, item)
        table.setSortingEnabled(True)


# ─── ALERTAS SIEM ─────────────────────────────────────────────────────────────


class AlertsView(QWidget):
    """Centro de alertas con filtros por severidad, regla y contenido."""

    COLUMNS: ClassVar[list[str]] = [
        "Severidad",
        "Regla",
        "Archivo",
        "Línea",
        "Contenido",
        "Timestamp",
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._all_alerts: list = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        self._count = _count_chip("0 EVENTOS")
        header = PageHeader(
            "Alertas de seguridad",
            "Eventos correlacionados por el motor SIEM sobre el lote activo.",
            "INICIO / OPERACIÓN / ALERTAS",
        )
        header.add_action(self._count)
        layout.addWidget(header)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_empty())
        self._stack.addWidget(self._build_content())
        layout.addWidget(self._stack, 1)

    def _build_empty(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(
            EmptyState(
                "alert",
                "Sin alertas que mostrar",
                "El motor SIEM evalúa el contenido del lote contra las reglas de "
                "detección. Ejecute un escaneo para generar eventos.",
            )
        )
        return page

    def _build_content(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        filters = QHBoxLayout()
        filters.setSpacing(8)

        sev_lbl = QLabel("SEVERIDAD")
        sev_lbl.setObjectName("microLabel")
        sev_lbl.setFont(micro(7))
        filters.addWidget(sev_lbl)

        self.severity_filter = QComboBox()
        self.severity_filter.addItems(
            [
                "Todas",
                "Crítico",
                "Alto",
                "Medio",
                "Bajo",
            ]
        )
        self.severity_filter.setMinimumHeight(38)
        self.severity_filter.currentTextChanged.connect(self._apply_filter)
        filters.addWidget(self.severity_filter)

        rule_lbl = QLabel("REGLA")
        rule_lbl.setObjectName("microLabel")
        rule_lbl.setFont(micro(7))
        filters.addWidget(rule_lbl)

        self.rule_filter = QComboBox()
        self.rule_filter.addItem("Todas")
        self.rule_filter.setMinimumHeight(38)
        self.rule_filter.currentTextChanged.connect(self._apply_filter)
        filters.addWidget(self.rule_filter)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar en contenido o archivo…")
        self.search_input.textChanged.connect(self._apply_filter)
        self.search_input.setMinimumHeight(38)
        self.search_input.setClearButtonEnabled(True)
        self.search_input.addAction(
            icon("search", tokens.palette()["text_3"], 16),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        filters.addWidget(self.search_input, 1)

        lay.addLayout(filters)

        self.table = QTableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        _style_table(self.table, stretch_col=4, content_cols=(0, 1, 2, 3, 5))
        self.table.setSortingEnabled(True)
        lay.addWidget(self.table, 1)
        return page

    def load_batch(self, batch_id: int) -> None:
        from app.repositories.analysis_repositories import AlertRepository

        alerts = AlertRepository().get_by_batch(batch_id)
        self._all_alerts = alerts
        rules = sorted({a.rule_name for a in alerts})
        self.rule_filter.blockSignals(True)
        self.rule_filter.clear()
        self.rule_filter.addItem("Todas")
        self.rule_filter.addItems(rules)
        self.rule_filter.blockSignals(False)
        self._populate_table(alerts)
        self._stack.setCurrentIndex(1)

    def _apply_filter(self) -> None:
        sev = self.severity_filter.currentText()
        rule = self.rule_filter.currentText()
        query = self.search_input.text().lower().strip()
        filtered = [
            a
            for a in self._all_alerts
            if (sev == "Todas" or a.severity.value == sev)
            and (rule == "Todas" or a.rule_name == rule)
            and (not query or query in a.line_content.lower() or query in a.filename.lower())
        ]
        self._populate_table(filtered)

    def _populate_table(self, alerts) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(alerts))
        sev_palette = tokens.severity_colors()
        muted = tokens.palette()["text_2"]

        for row, a in enumerate(alerts):
            color = sev_palette.get(a.severity.value, muted)
            sev_item = QTableWidgetItem(f"●  {a.severity.value.upper()}")
            sev_item.setForeground(QColor(color))
            sev_item.setFont(micro(7))
            self.table.setItem(row, 0, sev_item)

            rule = QTableWidgetItem(a.rule_name)
            rule.setFont(display(9, QFont.Weight.DemiBold, 0.1))
            self.table.setItem(row, 1, rule)

            filename = QTableWidgetItem(a.filename)
            filename.setFont(mono(8))
            filename.setForeground(QColor(muted))
            self.table.setItem(row, 2, filename)

            line = QTableWidgetItem(str(a.line_number))
            line.setFont(mono(8))
            line.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            line.setForeground(QColor(muted))
            self.table.setItem(row, 3, line)

            # La marca de tiempo ya vive en su propia columna: no la repetimos.
            body_text = re.sub(
                r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\s*",
                "",
                a.line_content or "",
            )
            content = QTableWidgetItem(body_text[:140])
            content.setToolTip(a.line_content)
            content.setFont(mono(8))
            self.table.setItem(row, 4, content)

            ts = a.event_timestamp.strftime("%Y-%m-%d  %H:%M:%S") if a.event_timestamp else "—"
            ts_item = QTableWidgetItem(ts)
            ts_item.setFont(mono(8))
            ts_item.setForeground(QColor(muted))
            self.table.setItem(row, 5, ts_item)

        self.table.setSortingEnabled(True)
        self._count.setText(f"{len(alerts)} EVENTOS")


# ─── INTEGRIDAD ───────────────────────────────────────────────────────────────


class IntegrityView(QWidget):
    """Bóveda de integridad: manifiesto SHA-256 y verificación puntual."""

    COLUMNS: ClassVar[list[str]] = ["Archivo", "SHA-256", "Calculado", "Estado"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        header = PageHeader(
            "Cadena de custodia",
            "Manifiesto de hashes y comparación del archivo actual contra el registro.",
            "INICIO / EVIDENCIA / INTEGRIDAD",
        )
        layout.addWidget(header)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_empty())
        self._stack.addWidget(self._build_content())
        layout.addWidget(self._stack, 1)

    def _build_empty(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(
            EmptyState(
                "shield",
                "Sin manifiesto de integridad",
                "Los hashes SHA-256 se registran durante el análisis. Ejecute un "
                "escaneo para construir la cadena de custodia del lote.",
            )
        )
        return page

    def _build_content(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        self._table_panel = Panel("Manifiesto SHA-256", "CADENA DE CUSTODIA")
        self.table = QTableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        _style_table(self.table, stretch_col=1, content_cols=(0, 2, 3))
        self.table.setSortingEnabled(True)
        self._table_panel.body.setContentsMargins(0, 0, 0, 0)
        self._table_panel.body.addWidget(self.table, 1)
        lay.addWidget(self._table_panel, 1)

        verify = Panel("Verificar un archivo", "COMPARAR CONTRA EL REGISTRO")
        verify.setMinimumHeight(132)
        row = QHBoxLayout()
        row.setSpacing(8)

        self.verify_path = QLineEdit()
        self.verify_path.setPlaceholderText("Ruta del archivo a verificar…")
        self.verify_path.setMinimumHeight(38)
        row.addWidget(self.verify_path, 1)

        browse_btn = make_icon_button("folder_open", "Examinar archivo", 38, 17)
        browse_btn.clicked.connect(self._browse_file)
        row.addWidget(browse_btn)

        verify_btn = QPushButton("Verificar integridad")
        verify_btn.setObjectName("primaryBtn")
        verify_btn.setMinimumHeight(38)
        verify_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        set_button_icon(verify_btn, "shield", 16, tokens.palette()["accent_ink"])
        verify_btn.clicked.connect(self._verify_file)
        row.addWidget(verify_btn)
        verify.body.addLayout(row)

        self.result_frame = QFrame()
        self.result_frame.setObjectName("well")
        self.result_frame.setVisible(False)
        res = QHBoxLayout(self.result_frame)
        res.setContentsMargins(12, 10, 12, 10)
        res.setSpacing(10)

        self.result_icon = QLabel()
        res.addWidget(self.result_icon, alignment=Qt.AlignmentFlag.AlignTop)

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        self.result_label.setFont(mono(8))
        self.result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        res.addWidget(self.result_label, 1)
        verify.body.addWidget(self.result_frame)

        lay.addWidget(verify)
        return page

    def load_batch(self, batch_id: int) -> None:
        from app.repositories.analysis_repositories import HashRepository

        self._current_batch_id = batch_id
        records = HashRepository().get_by_batch(batch_id)
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(records))
        accent = tokens.palette()["accent"]
        danger = tokens.palette()["danger"]
        muted = tokens.palette()["text_2"]

        for row, r in enumerate(records):
            name = QTableWidgetItem(r.filename)
            name.setFont(body(9))
            self.table.setItem(row, 0, name)

            hash_item = QTableWidgetItem(r.hash_sha256)
            hash_item.setFont(mono(8))
            hash_item.setForeground(QColor(muted))
            hash_item.setToolTip(r.hash_sha256)
            self.table.setItem(row, 1, hash_item)

            dt = r.calculated_at.strftime("%Y-%m-%d  %H:%M:%S") if r.calculated_at else "—"
            calc = QTableWidgetItem(dt)
            calc.setFont(mono(8))
            calc.setForeground(QColor(muted))
            self.table.setItem(row, 2, calc)

            ok = r.verification_status == "OK"
            status = QTableWidgetItem("●  ÍNTEGRO" if ok else "●  ALTERADO")
            status.setForeground(QColor(accent if ok else danger))
            status.setFont(micro(7))
            self.table.setItem(row, 3, status)

        self.table.setSortingEnabled(True)
        self._table_panel.body.setContentsMargins(0, 0, 0, 0)
        self._stack.setCurrentIndex(1)

    def _browse_file(self) -> None:
        from PyQt6.QtWidgets import QFileDialog

        path, _ = QFileDialog.getOpenFileName(self, "Seleccionar archivo a verificar")
        if path:
            self.verify_path.setText(path)

    def _show_result(self, kind: str, title: str, detail: str = "") -> None:
        palette = tokens.palette()
        color = {"ok": palette["accent"], "warn": palette["amber"], "bad": palette["danger"]}.get(
            kind, palette["text_2"]
        )
        icon_name = {"ok": "shield", "warn": "alert", "bad": "alert"}.get(kind, "info")
        self.result_icon.setPixmap(icon(icon_name, color, 18).pixmap(18, 18))
        self.result_label.setText(f"<b>{title}</b>" + (f"<br>{detail}" if detail else ""))
        self.result_label.setStyleSheet(f"color: {color}; background: transparent;")
        self.result_frame.setVisible(True)

    def _verify_file(self) -> None:
        from pathlib import Path

        from app.repositories.analysis_repositories import HashRepository
        from app.services.hash_service import HashService

        path_str = self.verify_path.text().strip()
        if not path_str:
            self._show_result("warn", "Seleccione un archivo para verificar.")
            return

        path = Path(path_str)
        if not path.exists():
            self._show_result("warn", "El archivo indicado no existe.")
            return

        if not getattr(self, "_current_batch_id", None):
            self._show_result("warn", "Cargue un lote de análisis primero.")
            return

        current_hash = HashService().calculate_sha256(path)
        stored_hash = HashRepository().get_hash_for_file(path.name, self._current_batch_id)

        if not stored_hash:
            self._show_result(
                "warn",
                f"'{path.name}' no está registrado en este lote.",
                "Verifique que el archivo pertenezca a la carpeta analizada.",
            )
        elif current_hash == stored_hash:
            self._show_result("ok", "Archivo íntegro", f"SHA-256: {current_hash}")
        else:
            self._show_result(
                "bad",
                "Archivo alterado",
                f"Registrado: {stored_hash}<br>Actual: {current_hash}",
            )


# ─── MÁS INFORMACIÓN ─────────────────────────────────────────────────────────


class AboutView(QWidget):
    """Ficha técnica del proyecto en formato dossier."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._build_ui()

    def _meta_row(self, key: str, value: str) -> QWidget:
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 7, 0, 7)
        lay.setSpacing(16)

        k = QLabel(key.upper())
        k.setObjectName("microLabel")
        k.setFont(micro(7))
        k.setFixedWidth(112)
        lay.addWidget(k)

        v = QLabel(value)
        v.setWordWrap(True)
        v.setFont(body(9))
        lay.addWidget(v, 1)
        return row

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Ficha del proyecto",
                "Alcance, tecnologías y créditos de la estación forense.",
                "INICIO / SISTEMA / MÁS INFORMACIÓN",
            )
        )

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        content = QWidget()
        content.setObjectName("contentArea")
        grid = QHBoxLayout(content)
        grid.setContentsMargins(0, 4, 6, 4)
        grid.setSpacing(16)

        left = QVBoxLayout()
        left.setSpacing(16)

        desc = Panel("Descripción", "PROPÓSITO")
        p = QLabel(
            "Forensic Suite SOC es una estación de trabajo para analistas de "
            "centros de operaciones de seguridad e investigadores forenses. "
            "Permite escanear evidencias digitales, calcular hashes, extraer "
            "indicadores de compromiso y correlacionar eventos con reglas SIEM."
        )
        p.setWordWrap(True)
        p.setObjectName("pageDescription")
        p.setFont(body(9))
        desc.body.addWidget(p)
        left.addWidget(desc)

        tech = Panel("Tecnologías", "STACK")
        for key, value in (
            ("Lenguaje", "Python 3.11+"),
            ("Interfaz", "PyQt6 · Qt 6.11"),
            ("Arquitectura", "Clean Architecture · MVVM · Repository"),
            ("Persistencia", "SQLite"),
            ("Análisis", "Matplotlib · expresiones regulares"),
            ("Seguridad", "bcrypt · hashlib (SHA-256)"),
        ):
            tech.body.addWidget(self._meta_row(key, value))
        left.addWidget(tech)
        left.addStretch()
        grid.addLayout(left, 3)

        right = Panel("Ficha", "REGISTRO")
        for key, value in (
            ("Desarrollador", "Luis Adrian Castillo Alvarez"),
            ("Lugar", "Tarapoto, San Martín"),
            ("Año", "2026"),
            ("Curso", "Python · Ciberseguridad 2026"),
            ("Laboratorio", "Analizador Defensivo"),
            ("Versión", "1.0.0"),
        ):
            right.body.addWidget(self._meta_row(key, value))
        right.body.addStretch()

        scope = Panel("Alcance del análisis", "REGLAS")
        for key, value in (
            ("Ingesta", "Inventario recursivo, metadatos y SHA-256"),
            ("IoCs", "IPv4, correos y URLs"),
            ("SIEM", "9 reglas de detección activas"),
            ("Salidas", "CSV de inventario, IoCs, alertas y hashes"),
        ):
            scope.body.addWidget(self._meta_row(key, value))
        right.body.addWidget(scope)
        grid.addWidget(right, 2)

        scroll.setWidget(content)
        layout.addWidget(scroll, 1)
