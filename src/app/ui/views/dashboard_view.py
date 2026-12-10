"""
Forensic Suite SOC — Dashboard
================================
Panel de estado del lote: franja de métricas, cobertura y análisis estadístico.
Sin evidencia cargada muestra un flujo de inicio, no gráficos vacíos.
"""

from __future__ import annotations

import matplotlib
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.logger import get_logger
from app.ui.components.widgets import (
    EmptyState,
    MetricCell,
    MetricStrip,
    PageHeader,
    Panel,
    VDivider,
    set_button_icon,
)
from app.ui.themes import tokens
from app.ui.themes.theme_manager import ThemeManager
from app.ui.themes.tokens import body, display, mono

matplotlib.use("QtAgg")
matplotlib.rcParams["font.family"] = "Segoe UI"

logger = get_logger("ui.dashboard")


class DashboardView(QWidget):
    """Dashboard ejecutivo con métricas y gráficos del lote activo."""

    scan_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._current_batch_id: int | None = None
        self._build_ui()
        self._show_empty()

    # ── Construcción ─────────────────────────────────────────────────────────
    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        header = PageHeader(
            "Panel de análisis",
            "Estado del lote, cobertura de la evidencia y señales detectadas.",
            "INICIO / DASHBOARD",
        )
        scan_btn = QPushButton("Escanear evidencias")
        scan_btn.setObjectName("primaryBtn")
        scan_btn.setFixedHeight(36)
        scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        set_button_icon(scan_btn, "scan", 16, tokens.palette()["accent_ink"])
        scan_btn.clicked.connect(self.scan_requested.emit)
        header.add_action(scan_btn)
        layout.addWidget(header)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_empty_page())
        self._stack.addWidget(self._build_analysis_page())
        layout.addWidget(self._stack, 1)

    def _build_empty_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 8, 0, 0)
        lay.setSpacing(18)

        empty = EmptyState(
            "scan",
            "Todavía no hay evidencia analizada",
            "Seleccione una carpeta de evidencias para ejecutar el pipeline "
            "forense. Al terminar, este panel se llenará con métricas, "
            "indicadores y alertas del lote.",
            "Seleccionar carpeta de evidencias",
        )
        empty.action_button.clicked.connect(self.scan_requested.emit)
        lay.addWidget(empty, 1)

        # Secuencia real de trabajo (no decoración).
        steps = QFrame()
        steps.setObjectName("panel")
        row = QHBoxLayout(steps)
        row.setContentsMargins(22, 16, 22, 16)
        row.setSpacing(20)

        for idx, (num, title, desc) in enumerate(
            [
                ("01", "Seleccione la carpeta", "Apunte al directorio con la evidencia digital."),
                ("02", "Ejecute el análisis", "Hashing, extracción de IoCs y reglas SIEM."),
                ("03", "Revise los módulos", "Inventario, integridad y alertas correlacionadas."),
            ]
        ):
            if idx:
                row.addWidget(VDivider())
            col = QVBoxLayout()
            col.setSpacing(3)
            step_num = QLabel(num)
            step_num.setObjectName("stepNumber")
            step_num.setFont(mono(8))
            col.addWidget(step_num)
            step_title = QLabel(title)
            step_title.setFont(display(10, QFont.Weight.DemiBold, 0.2))
            col.addWidget(step_title)
            step_desc = QLabel(desc)
            step_desc.setObjectName("pageDescription")
            step_desc.setFont(body(8))
            step_desc.setWordWrap(True)
            col.addWidget(step_desc)
            row.addLayout(col, 1)

        lay.addWidget(steps)
        return page

    def _build_analysis_page(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        content = QWidget()
        content.setObjectName("contentArea")
        lay = QVBoxLayout(content)
        lay.setContentsMargins(0, 4, 6, 4)
        lay.setSpacing(16)

        # Franja de métricas (una superficie continua, no cuatro tarjetas).
        self._metrics = MetricStrip()
        self.m_files = MetricCell("Archivos analizados", "0", "en el lote", first=True)
        self.m_ips = MetricCell("IPs únicas", "0", "indicadores de red")
        self.m_critical = MetricCell("Alertas críticas", "0", "requieren revisión", "critical")
        self.m_integrity = MetricCell("Archivos íntegros", "0", "SHA-256 registrado", "success")
        for cell in (self.m_files, self.m_ips, self.m_critical, self.m_integrity):
            self._metrics.add_metric(cell)
        lay.addWidget(self._metrics)

        # Fila de gráficos.
        charts = QHBoxLayout()
        charts.setSpacing(16)

        self.fig_ips, self.ax_ips = self._make_figure((5.2, 3.1))
        self.canvas_ips = FigureCanvas(self.fig_ips)
        self.canvas_ips.setMinimumHeight(300)
        self.canvas_ips.setStyleSheet("background: transparent;")
        ips_panel = Panel("Top 10 IPs sospechosas", "FRECUENCIA")
        ips_panel.body.addWidget(self.canvas_ips, 1)
        charts.addWidget(ips_panel, 3)

        self.fig_sev, self.ax_sev = self._make_figure((4.0, 3.1))
        self.canvas_sev = FigureCanvas(self.fig_sev)
        self.canvas_sev.setMinimumHeight(300)
        self.canvas_sev.setStyleSheet("background: transparent;")
        sev_panel = Panel("Alertas por severidad", "DISTRIBUCIÓN")
        sev_panel.body.addWidget(self.canvas_sev, 1)
        charts.addWidget(sev_panel, 2)

        lay.addLayout(charts)

        self.fig_ext, self.ax_ext = self._make_figure((10.0, 2.6))
        self.canvas_ext = FigureCanvas(self.fig_ext)
        self.canvas_ext.setMinimumHeight(240)
        self.canvas_ext.setStyleSheet("background: transparent;")
        ext_panel = Panel("Distribución de extensiones", "TOP 8")
        ext_panel.body.addWidget(self.canvas_ext, 1)
        lay.addWidget(ext_panel)

        lay.addStretch()
        scroll.setWidget(content)
        return scroll

    # ── Figuras ──────────────────────────────────────────────────────────────
    def _make_figure(self, size: tuple[float, float]) -> tuple[Figure, any]:
        colors = ThemeManager.mpl_colors()
        fig = Figure(figsize=size, dpi=100, facecolor=colors["bg"])
        ax = fig.add_subplot(111, facecolor=colors["bg"])
        return fig, ax

    def _empty_axes(self, ax, message: str) -> None:
        colors = ThemeManager.mpl_colors()
        ax.clear()
        ax.set_facecolor(colors["bg"])
        ax.text(
            0.5,
            0.5,
            message,
            color=colors["fg"],
            alpha=0.75,
            ha="center",
            va="center",
            transform=ax.transAxes,
            fontsize=10,
        )
        ax.set_xticks([])
        ax.set_yticks([])
        for spine in ax.spines.values():
            spine.set_visible(False)

    def _style_bar_axes(self, ax, horizontal: bool = False) -> None:
        colors = ThemeManager.mpl_colors()
        for spine in ax.spines.values():
            spine.set_visible(False)
        axis = ax.xaxis if horizontal else ax.yaxis
        axis.grid(True, color=colors["grid"], linewidth=0.8, alpha=0.7)
        ax.set_axisbelow(True)
        ax.tick_params(colors=colors["fg"], labelsize=8, length=0, pad=6)
        if horizontal:
            ax.yaxis.grid(False)
            ax.xaxis.grid(True, color=colors["grid"], linewidth=0.8, alpha=0.7)
        else:
            ax.xaxis.grid(False)
            ax.yaxis.grid(True, color=colors["grid"], linewidth=0.8, alpha=0.7)

    # ── Datos ────────────────────────────────────────────────────────────────
    def _show_empty(self) -> None:
        self._stack.setCurrentIndex(0)

    def update_data(self, batch_id: int) -> None:
        """Carga un lote y renderiza métricas y gráficos."""
        self._current_batch_id = batch_id
        try:
            from app.core.constants import IoCType
            from app.repositories.analysis_repositories import (
                AlertRepository,
                BatchRepository,
                InventoryRepository,
                IoCRepository,
            )

            batch_repo = BatchRepository()
            inv_repo = InventoryRepository()
            ioc_repo = IoCRepository()
            alert_repo = AlertRepository()

            batch = batch_repo.get_by_id(batch_id)
            if not batch:
                self._show_empty()
                return

            files = inv_repo.get_by_batch(batch_id)
            top_ips = ioc_repo.get_top_ips(batch_id, 10)
            sev_counts = alert_repo.get_counts_by_severity(batch_id)
            iocs = ioc_repo.get_by_batch(batch_id, IoCType.IP)
            unique_ips = len({i.value for i in iocs})
            critical = sev_counts.get("Crítico", 0)
            intact = sum(1 for f in files if f.hash_sha256)

            self.m_files.set_value(f"{batch.total_files:,}")
            self.m_ips.set_value(f"{unique_ips:,}")
            self.m_critical.set_value(f"{critical:,}")
            self.m_integrity.set_value(f"{intact:,}")
            self.m_critical.set_meta("requieren revisión" if critical else "sin hallazgos")
            self.m_integrity.set_meta("hash verificado" if intact else "sin hash registrado")

            self._render_ips(top_ips)
            self._render_severity(sev_counts)
            self._render_extensions(files)
            self._stack.setCurrentIndex(1)
        except Exception as e:
            logger.error(f"Error actualizando dashboard: {e}")

    def _render_ips(self, top_ips) -> None:
        colors = ThemeManager.mpl_colors()
        ax, fig = self.ax_ips, self.fig_ips
        ax.clear()
        fig.patch.set_facecolor(colors["bg"])
        ax.set_facecolor(colors["bg"])

        if top_ips:
            ips, freqs = zip(*top_ips, strict=False)
            ax.barh(
                list(ips),
                list(freqs),
                color=colors["bar"],
                height=0.55,
                alpha=0.9,
            )
            self._style_bar_axes(ax, horizontal=True)
            ax.set_xlabel("Apariciones", color=colors["fg"], fontsize=8, labelpad=8)
            ax.invert_yaxis()
            fig.subplots_adjust(left=0.22, right=0.98, top=0.96, bottom=0.16)
        else:
            self._empty_axes(ax, "Sin direcciones IP en este lote")
        self.canvas_ips.draw()

    def _render_severity(self, sev_counts: dict) -> None:
        colors = ThemeManager.mpl_colors()
        ax, fig = self.ax_sev, self.fig_sev
        ax.clear()
        fig.patch.set_facecolor(colors["bg"])
        ax.set_facecolor(colors["bg"])

        palette_map = tokens.severity_colors()
        order = ["Crítico", "Alto", "Medio", "Bajo"]
        values, labels, clrs = [], [], []
        for name in order:
            value = sev_counts.get(name, 0)
            if value:
                values.append(value)
                labels.append(name)
                clrs.append(palette_map[name])

        if values:
            _wedges, _labels, pcts = ax.pie(
                values,
                labels=labels,
                colors=clrs,
                startangle=90,
                counterclock=False,
                autopct="%1.0f%%",
                pctdistance=0.78,
                textprops={"color": colors["fg"], "fontsize": 8},
                wedgeprops={"width": 0.40, "edgecolor": colors["bg"], "linewidth": 2},
            )
            for pct in pcts:
                pct.set_color(colors["text"])
                pct.set_fontsize(8)
            ax.text(
                0,
                0,
                f"{sum(values)}\nalertas",
                ha="center",
                va="center",
                color=colors["text"],
                fontsize=11,
                fontweight="600",
            )
            fig.subplots_adjust(left=0.02, right=0.98, top=0.96, bottom=0.06)
        else:
            self._empty_axes(ax, "Sin alertas en este lote")
        self.canvas_sev.draw()

    def _render_extensions(self, files) -> None:
        colors = ThemeManager.mpl_colors()
        ax, fig = self.ax_ext, self.fig_ext
        ax.clear()
        fig.patch.set_facecolor(colors["bg"])
        ax.set_facecolor(colors["bg"])

        if files:
            from collections import Counter

            ext_counts = Counter(f.extension or "(sin ext.)" for f in files)
            top = ext_counts.most_common(8)
            exts, counts = zip(*top, strict=False)
            ax.bar(
                list(exts),
                list(counts),
                color=colors["bar"],
                width=0.55,
                alpha=0.9,
            )
            self._style_bar_axes(ax, horizontal=False)
            ax.set_ylabel("Archivos", color=colors["fg"], fontsize=8, labelpad=8)
            fig.subplots_adjust(left=0.07, right=0.99, top=0.96, bottom=0.22)
        else:
            self._empty_axes(ax, "Sin archivos en este lote")
        self.canvas_ext.draw()

    def refresh_theme(self) -> None:
        """Re-renderiza los gráficos con la paleta del tema activo."""
        if self._current_batch_id:
            self.update_data(self._current_batch_id)
        else:
            self._show_empty()
