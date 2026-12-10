"""
Forensic Suite SOC — Componentes UI reutilizables
===================================================
Piezas del lenguaje visual: encabezados de página, paneles, franja de métricas,
estados vacíos, badges, consola. Sin emojis: iconos vectoriales.
"""

from __future__ import annotations

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.constants import Severity
from app.ui.components.icons import has_icon, icon, icon_pixmap
from app.ui.themes import tokens
from app.ui.themes.tokens import body, display, micro, mono

# ─── Divisores ────────────────────────────────────────────────────────────────


class HDivider(QFrame):
    """Línea capilar horizontal."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("hairline")
        self.setFixedHeight(1)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)


class VDivider(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("hairline")
        self.setFixedWidth(1)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)


# ─── Encabezado de página ─────────────────────────────────────────────────────


class PageHeader(QWidget):
    """Cabecera editorial: ruta técnica, título, descripción y acciones."""

    def __init__(self, title: str, description: str = "", crumb: str = "", parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        if crumb:
            crumb_lbl = QLabel(crumb.upper())
            crumb_lbl.setObjectName("pageBreadcrumb")
            crumb_lbl.setFont(mono(8))
            layout.addWidget(crumb_lbl)
            layout.addSpacing(7)

        row = QHBoxLayout()
        row.setSpacing(16)

        text_col = QVBoxLayout()
        text_col.setSpacing(5)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("pageTitle")
        self.title_label.setFont(display(19))
        text_col.addWidget(self.title_label)

        if description:
            self.desc_label = QLabel(description)
            self.desc_label.setObjectName("pageDescription")
            self.desc_label.setFont(body(9))
            self.desc_label.setWordWrap(True)
            text_col.addWidget(self.desc_label)

        row.addLayout(text_col, 1)

        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        row.addLayout(self.actions, 0)

        layout.addLayout(row)
        layout.addSpacing(14)
        layout.addWidget(HDivider())

    def add_action(self, widget: QWidget) -> None:
        self.actions.addWidget(widget)


# ─── Panel ────────────────────────────────────────────────────────────────────


class Panel(QFrame):
    """Superficie de contenido con cabecera técnica opcional."""

    def __init__(self, title: str = "", meta: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("panel")
        self._outer = QVBoxLayout(self)
        self._outer.setContentsMargins(0, 0, 0, 0)
        self._outer.setSpacing(0)

        self._head = None
        self._head_layout = None
        if title:
            self._head = QWidget()
            self._head.setObjectName("panelHeader")
            self._head_layout = QHBoxLayout(self._head)
            self._head_layout.setContentsMargins(16, 11, 14, 11)
            self._head_layout.setSpacing(10)

            title_lbl = QLabel(title)
            title_lbl.setObjectName("panelTitle")
            title_lbl.setFont(display(10, QFont.Weight.DemiBold, 0.4))
            self._head_layout.addWidget(title_lbl)

            if meta:
                meta_lbl = QLabel(meta)
                meta_lbl.setObjectName("panelMeta")
                meta_lbl.setFont(mono(8))
                self._head_layout.addWidget(meta_lbl)

            self._head_layout.addStretch()
            self._outer.addWidget(self._head)

        self.body = QVBoxLayout()
        self.body.setContentsMargins(16, 14, 16, 16)
        self.body.setSpacing(10)
        self._outer.addLayout(self.body, 1)

    def add_header_widget(self, widget: QWidget) -> None:
        if self._head_layout is not None:
            self._head_layout.addWidget(widget)


# ─── Franja de métricas ───────────────────────────────────────────────────────


class MetricCell(QFrame):
    """Una métrica dentro de una franja continua (no una tarjeta aislada)."""

    clicked = pyqtSignal()

    def __init__(
        self,
        label: str,
        value: str = "0",
        meta: str = "",
        variant: str = "default",
        first: bool = False,
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("metricCellFirst" if first else "metricCell")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumHeight(92)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(3)
        layout.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        cap = QLabel(label.upper())
        cap.setObjectName("metricLabel")
        cap.setFont(micro(8))
        layout.addWidget(cap)

        value_name = {
            "critical": "metricValueCritical",
            "success": "metricValueSuccess",
            "warning": "metricValueWarning",
        }.get(variant, "metricValue")
        self.value_label = QLabel(value)
        self.value_label.setObjectName(value_name)
        self.value_label.setFont(display(26))
        layout.addWidget(self.value_label)

        self.meta_label = QLabel(meta)
        self.meta_label.setObjectName("metricMeta")
        self.meta_label.setFont(mono(8))
        self.meta_label.setVisible(bool(meta))
        layout.addWidget(self.meta_label)

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)

    def set_meta(self, meta: str) -> None:
        self.meta_label.setText(meta)
        self.meta_label.setVisible(bool(meta))

    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)


class MetricStrip(QFrame):
    """Contenedor de métricas separadas por reglas capilares."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("metricStrip")
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(0)
        self._count = 0

    def add_metric(self, metric: MetricCell) -> None:
        if self._count == 0:
            metric.setObjectName("metricCellFirst")
        self._layout.addWidget(metric)
        self._count += 1


# ─── Estado vacío ─────────────────────────────────────────────────────────────


class EmptyState(QFrame):
    """Invitación a actuar cuando todavía no hay evidencia cargada."""

    def __init__(
        self,
        icon_name: str = "folder",
        title: str = "",
        body_text: str = "",
        action_text: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("emptyState")
        self._action = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 34, 28, 34)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        colors = tokens.palette()
        icon_lbl = QLabel()
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setPixmap(icon_pixmap(icon_name, colors["text_3"], 34))
        layout.addWidget(icon_lbl)

        if title:
            t = QLabel(title)
            t.setObjectName("emptyTitle")
            t.setFont(display(12))
            t.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(t)

        if body_text:
            b = QLabel(body_text)
            b.setObjectName("emptyBody")
            b.setFont(body(9))
            b.setWordWrap(True)
            b.setAlignment(Qt.AlignmentFlag.AlignCenter)
            b.setMinimumWidth(360)
            b.setMaximumWidth(460)
            layout.addWidget(b, alignment=Qt.AlignmentFlag.AlignCenter)

        if action_text:
            self._action = QPushButton(action_text)
            self._action.setObjectName("primaryBtn")
            self._action.setCursor(Qt.CursorShape.PointingHandCursor)
            layout.addSpacing(8)
            layout.addWidget(self._action, alignment=Qt.AlignmentFlag.AlignCenter)

    @property
    def action_button(self) -> QPushButton | None:
        return self._action


# ─── Botón de icono ───────────────────────────────────────────────────────────


def make_icon_button(
    icon_name: str,
    tooltip: str = "",
    size: int = 34,
    icon_size: int = 18,
    color: str | None = None,
    object_name: str = "iconBtn",
) -> QPushButton:
    """Botón cuadrado con icono vectorial y tooltip."""
    btn = QPushButton()
    btn.setObjectName(object_name)
    btn.setFixedSize(size, size)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if tooltip:
        btn.setToolTip(tooltip)
    set_button_icon(btn, icon_name, icon_size, color)
    return btn


def set_button_icon(
    btn: QPushButton, icon_name: str, size: int = 18, color: str | None = None
) -> None:
    colors = tokens.palette()
    btn.setIcon(icon(icon_name, color or colors["text_2"], size))
    btn.setIconSize(QSize(size, size))


# ─── Badge de severidad ───────────────────────────────────────────────────────

SEVERITY_BADGE_IDS = {
    Severity.CRITICAL: "badgeCritical",
    Severity.HIGH: "badgeHigh",
    Severity.MEDIUM: "badgeMedium",
    Severity.LOW: "badgeLow",
}

SEVERITY_LABELS = {
    Severity.CRITICAL: "CRÍTICO",
    Severity.HIGH: "ALTO",
    Severity.MEDIUM: "MEDIO",
    Severity.LOW: "BAJO",
}

# Alias mantenido por compatibilidad.
SEVERITY_SYMBOLS = SEVERITY_LABELS


class SeverityBadge(QLabel):
    """Etiqueta coloreada de nivel de severidad."""

    def __init__(self, severity: Severity, parent=None):
        super().__init__(SEVERITY_LABELS.get(severity, severity.value), parent)
        self.setObjectName(SEVERITY_BADGE_IDS.get(severity, "badgeLow"))
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFont(micro(7, QFont.Weight.DemiBold, 0.8))
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)


# ─── Consola de logs ─────────────────────────────────────────────────────────


def _log_colors() -> dict[str, str]:
    p = tokens.palette()
    return {
        "INFO": p["accent"],
        "WARN": p["amber"],
        "ERROR": p["danger"],
        "SUCCESS": p["accent"],
        "DEBUG": p["text_3"],
    }


class LogConsole(QTextEdit):
    """Consola de logs en tiempo real, con color por nivel."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("logConsole")
        self.setReadOnly(True)
        self.setMaximumHeight(190)
        self.setFont(mono(9))
        self.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)

    def append_log(self, message: str, level: str = "INFO") -> None:
        color = _log_colors().get(level.upper(), tokens.palette()["text_2"])
        muted = tokens.palette()["text_3"]
        from datetime import datetime

        ts = datetime.now().strftime("%H:%M:%S")
        html = (
            f'<span style="color:{muted};">{ts}</span> '
            f'<span style="color:{color};font-weight:600;">{level.upper():<7}</span> '
            f'<span style="color:{tokens.palette()["text"]};">{message}</span>'
        )
        self.append(html)
        sb = self.verticalScrollBar()
        sb.setValue(sb.maximum())

    def clear_logs(self) -> None:
        self.clear()


# ─── Título de sección ────────────────────────────────────────────────────────


class SectionTitle(QLabel):
    """Etiqueta de sección: micro-tipografía con tracking de instrumento."""

    def __init__(self, text: str, parent=None):
        super().__init__(text.upper(), parent)
        self.setObjectName("sectionTitle")
        self.setFont(micro(9, QFont.Weight.DemiBold, 1.2))


# ─── Compatibilidad: KPI Card ────────────────────────────────────────────────


class KPICard(QFrame):
    """Tarjeta de métrica (se mantiene por compatibilidad con el escáner)."""

    clicked = pyqtSignal()

    def __init__(
        self,
        label: str,
        value: str = "0",
        icon_name: str = "grid",
        variant: str = "default",
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("kpiCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumHeight(88)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(14)

        colors = tokens.palette()
        icon_lbl = QLabel()
        icon_lbl.setObjectName("kpiIcon")
        if has_icon(icon_name):
            icon_lbl.setPixmap(icon_pixmap(icon_name, colors["text_3"], 24))
        else:
            icon_lbl.setText(icon_name)
        layout.addWidget(icon_lbl)

        right = QVBoxLayout()
        right.setSpacing(1)
        right.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        self.value_label = QLabel(value)
        self.value_label.setObjectName("kpiValue")
        self.value_label.setFont(display(22))
        right.addWidget(self.value_label)

        cap = QLabel(label.upper())
        cap.setObjectName("kpiLabel")
        cap.setFont(micro(8))
        right.addWidget(cap)
        layout.addLayout(right)
        layout.addStretch()

        if variant != "default":
            self.setObjectName(f"kpiCard{variant.capitalize()}")

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)

    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)


# ─── Animación de entrada ────────────────────────────────────────────────────


def fade_in(widget: QWidget, duration: int = 320) -> None:
    """Aparición sobria, desde un estado ya visible (evita layout shift)."""
    from PyQt6.QtCore import QEasingCurve, QPropertyAnimation

    effect = QGraphicsOpacityEffect(widget)
    widget.setGraphicsEffect(effect)
    anim = QPropertyAnimation(effect, b"opacity", widget)
    anim.setDuration(duration)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)
    widget._fade_anim = anim  # type: ignore[attr-defined]
