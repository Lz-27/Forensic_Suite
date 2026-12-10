"""
Forensic Suite SOC — Vista de Login
=====================================
Consola de ingesta: panel de marca instrumentado + formulario de acceso.
Sin tarjetas flotantes ni emojis. Una sola animación: barrido de escaneo.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

from PyQt6.QtCore import (
    QEasingCurve,
    QElapsedTimer,
    QPointF,
    QPropertyAnimation,
    QRectF,
    Qt,
    QTimer,
    pyqtProperty,
    pyqtSignal,
)
from PyQt6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPen
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.core.logger import get_logger
from app.ui.components.icons import icon
from app.ui.components.widgets import HDivider, fade_in, set_button_icon
from app.ui.themes import tokens
from app.ui.themes.tokens import body, display, micro, mono

logger = get_logger("ui.login")


# ─── Lienzo de marca: retícula de calibración + partículas neón + barrido ────


@dataclass(slots=True)
class _NeonParticle:
    """Partícula sutil de telemetría descendente."""

    x: float  # Posición horizontal normalizada [0.0, 1.0]
    y: float  # Posición vertical normalizada [0.0, 1.0]
    speed: float  # Velocidad vertical normalizada (altura / segundo)
    radius: float  # Radio del núcleo en píxeles
    alpha: float  # Opacidad base [0.0, 1.0]
    tail: float  # Longitud de estela en píxeles
    phase: float  # Fase inicial para modulación suave de brillo


class BrandCanvas(QWidget):
    """Fondo dibujado: retícula animada, partículas neón discretas y barrido."""

    _RING_RADII = (96, 156, 224, 300, 380)
    # (velocidad_deg_s, ángulo_inicio_deg, extensión_deg) por cada aro
    _ORBITAL_ARCS = (
        (5.5, 40.0, 52.0),
        (-3.8, 195.0, 64.0),
        (7.2, 18.0, 74.0),
        (-2.6, 280.0, 58.0),
        (3.2, 125.0, 48.0),
    )

    def __init__(self, parent=None):
        super().__init__(parent)
        self._scan = 0.0
        self._anim: QPropertyAnimation | None = None
        self._elapsed = 0.0

        # RNG determinista para animación de UI, no criptográfico.
        rng = random.Random(2026)  # nosec B311
        self._particles: list[_NeonParticle] = [
            _NeonParticle(
                x=rng.uniform(0.04, 0.96),
                y=rng.uniform(0.0, 1.0),
                speed=rng.uniform(0.020, 0.052),
                radius=rng.uniform(1.0, 1.75),
                alpha=rng.uniform(0.32, 0.78),
                tail=rng.uniform(7.0, 16.0),
                phase=rng.uniform(0.0, math.tau),
            )
            for _ in range(28)
        ]

        self._clock = QElapsedTimer()
        self._timer = QTimer(self)
        self._timer.setInterval(25)  # ~40 FPS: fluido y ligero en CPU
        self._timer.timeout.connect(self._on_tick)

    def _get_scan(self) -> float:
        return self._scan

    def _set_scan(self, value: float) -> None:
        self._scan = max(0.0, min(1.0, value))
        self.update()

    scan_progress = pyqtProperty(float, fget=_get_scan, fset=_set_scan)

    def play_scan(self) -> None:
        self._anim = QPropertyAnimation(self, b"scan_progress", self)
        self._anim.setDuration(1150)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.start()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._clock.start()
        if not self._timer.isActive():
            self._timer.start()

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def _on_tick(self) -> None:
        dt = min(self._clock.restart() / 1000.0, 0.1)
        self._elapsed += dt

        for pt in self._particles:
            pt.y += pt.speed * dt
            if pt.y > 1.04:
                pt.y = -0.04
        self.update()

    def _draw_neon_particles(self, painter: QPainter, w: int, h: int, accent_hex: str) -> None:
        base_color = QColor(accent_hex)
        for pt in self._particles:
            # Desvanecimiento suave en bordes superior e inferior
            edge_fade = 1.0
            if pt.y < 0.08:
                edge_fade = max(0.0, pt.y / 0.08)
            elif pt.y > 0.88:
                edge_fade = max(0.0, (1.0 - pt.y) / 0.12)

            twinkle = 0.78 + 0.22 * math.sin(self._elapsed * 1.4 + pt.phase)
            opacity = pt.alpha * edge_fade * twinkle
            if opacity <= 0.02:
                continue

            px = pt.x * w
            py = pt.y * h

            # Estela vertical tenue
            grad = QLinearGradient(px, py - pt.tail, px, py)
            tail_top = QColor(base_color)
            tail_top.setAlpha(0)
            tail_bot = QColor(base_color)
            tail_bot.setAlpha(int(48 * opacity))
            grad.setColorAt(0.0, tail_top)
            grad.setColorAt(1.0, tail_bot)
            painter.setPen(QPen(grad, 1.0))
            painter.drawLine(QPointF(px, py - pt.tail), QPointF(px, py))

            # Halo neón difuso
            painter.setPen(Qt.PenStyle.NoPen)
            halo = QColor(base_color)
            halo.setAlpha(int(26 * opacity))
            painter.setBrush(halo)
            painter.drawEllipse(QPointF(px, py), pt.radius * 2.6, pt.radius * 2.6)

            # Núcleo nítido
            core = QColor(base_color)
            core.setAlpha(int(165 * opacity))
            painter.setBrush(core)
            painter.drawEllipse(QPointF(px, py), pt.radius, pt.radius)

    def paintEvent(self, event):
        p = tokens.palette()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w, h = self.width(), self.height()
        painter.fillRect(self.rect(), QColor(p["bg_alt"]))

        # 1. Partículas neón descendentes en el fondo.
        self._draw_neon_particles(painter, w, h, p["accent"])

        # 2. Retícula: círculos concéntricos con respiración armónica sutil.
        cx, cy = w * 0.66, h * 0.46
        painter.setBrush(Qt.BrushStyle.NoBrush)

        ring = QColor(p["text"])
        accent = QColor(p["accent"])
        animated_radii: list[float] = []

        for i, base_r in enumerate(self._RING_RADII):
            # Respiración armónica desfasada (±2.0 px)
            r = base_r + math.sin(self._elapsed * 0.75 + i * 0.95) * 2.0
            animated_radii.append(r)

            ring.setAlpha(34 - i * 5)
            painter.setPen(QPen(ring, 1))
            painter.drawEllipse(QPointF(cx, cy), r, r)

            # Segmento orbital rotatorio sutil en cada aro
            speed_deg, start_deg, span_deg = self._ORBITAL_ARCS[i]
            angle = start_deg + self._elapsed * speed_deg
            arc_color = QColor(accent if i == 2 else ring)
            arc_color.setAlpha(58 if i == 2 else (28 - i * 3))
            arc_pen = QPen(arc_color, 1.5 if i == 2 else 1.1)
            arc_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            painter.setPen(arc_pen)
            painter.drawArc(
                QRectF(cx - r, cy - r, r * 2.0, r * 2.0),
                int(angle * 16),
                int(span_deg * 16),
            )

            # Pequeño nodo indicador orbitando en el aro principal (r=224)
            if i == 2:
                tip_rad = math.radians(-(angle + span_deg))
                nx = cx + r * math.cos(tip_rad)
                ny = cy + r * math.sin(tip_rad)
                painter.setPen(Qt.PenStyle.NoPen)
                glow = QColor(accent)
                glow.setAlpha(45)
                painter.setBrush(glow)
                painter.drawEllipse(QPointF(nx, ny), 4.5, 4.5)
                dot = QColor(accent)
                dot.setAlpha(185)
                painter.setBrush(dot)
                painter.drawEllipse(QPointF(nx, ny), 1.8, 1.8)
                painter.setBrush(Qt.BrushStyle.NoBrush)

        # 3. Cruz de calibración con marcas cardinales.
        tick_pen = QPen(QColor(p["line_strong"]), 1)
        painter.setPen(tick_pen)
        painter.drawLine(QPointF(cx - 380, cy), QPointF(cx - 40, cy))
        painter.drawLine(QPointF(cx + 40, cy), QPointF(cx + 380, cy))
        painter.drawLine(QPointF(cx, cy - 380), QPointF(cx, cy - 40))
        painter.drawLine(QPointF(cx, cy + 40), QPointF(cx, cy + 380))

        painter.setPen(QPen(QColor(p["line"]), 1))
        for r in animated_radii:
            painter.drawLine(QPointF(cx, cy - r - 5), QPointF(cx, cy - r + 5))
            painter.drawLine(QPointF(cx - r - 5, cy), QPointF(cx - r + 5, cy))

        # 4. Barrido único de escaneo.
        if 0.0 < self._scan < 1.0:
            y = cy - 330 + (660 * self._scan)
            sweep = QColor(p["accent"])
            sweep.setAlpha(70)
            painter.setPen(QPen(sweep, 1.2))
            painter.drawLine(QPointF(cx - 350, y), QPointF(cx + 350, y))
            hot = QColor(p["accent"])
            hot.setAlpha(190)
            painter.setPen(QPen(hot, 1.6))
            painter.drawLine(QPointF(cx - 120, y), QPointF(cx + 120, y))

        # 5. Marcas de encuadre en las esquinas.
        edge = QColor(p["line_strong"])
        painter.setPen(QPen(edge, 1.2))
        m, ln = 26, 18
        for x, y, dx, dy in (
            (m, m, 1, 1),
            (w - m, m, -1, 1),
            (m, h - m, 1, -1),
            (w - m, h - m, -1, -1),
        ):
            painter.drawLine(QPointF(x, y), QPointF(x + ln * dx, y))
            painter.drawLine(QPointF(x, y), QPointF(x, y + ln * dy))

        painter.end()


# ─── Vista ────────────────────────────────────────────────────────────────────


class LoginView(QWidget):
    """
    Pantalla de acceso dividida: identidad a la izquierda, credenciales a la
    derecha.

    Signals:
        login_requested(str, str): (username, password)
    """

    login_requested = pyqtSignal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("loginSplit")
        self.setMinimumSize(980, 640)
        self._build_ui()
        self._play_intro()

    # ── Construcción ─────────────────────────────────────────────────────────
    def _build_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_brand(), 3)
        root.addWidget(self._build_form(), 2)

    def _build_brand(self) -> QWidget:
        self._brand_canvas = BrandCanvas()
        self._brand_canvas.setObjectName("loginBrand")
        self._brand_canvas.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        # Contenido superpuesto al lienzo.
        overlay = QWidget(self._brand_canvas)
        overlay.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        overlay.setStyleSheet("background: transparent;")

        lay = QVBoxLayout(overlay)
        lay.setContentsMargins(54, 44, 54, 40)
        lay.setSpacing(0)

        # Fila superior: marca + estado.
        top = QHBoxLayout()
        top.setSpacing(10)

        mark = QLabel()
        mark.setPixmap(icon("logo", tokens.palette()["accent"], 26).pixmap(26, 26))
        top.addWidget(mark)

        brand_cap = QLabel("FORENSIC SUITE  /  SOC")
        brand_cap.setObjectName("loginSubtitle")
        brand_cap.setFont(micro(8, QFont.Weight.DemiBold, 1.3))
        top.addWidget(brand_cap)
        top.addStretch()

        self._brand_status = QLabel("●  NODO LOCAL")
        self._brand_status.setObjectName("loginFooter")
        self._brand_status.setFont(mono(8))
        self._brand_status.setStyleSheet(
            f"color: {tokens.palette()['accent']}; background: transparent;"
        )
        top.addWidget(self._brand_status)
        lay.addLayout(top)

        lay.addStretch(3)

        # Declaración tipográfica.
        wordmark_top = QLabel("FORENSIC")
        wordmark_top.setObjectName("brandWordmark")
        wordmark_top.setFont(display(44, QFont.Weight.DemiBold, 1.0))
        wordmark_top.setStyleSheet("background: transparent;")
        lay.addWidget(wordmark_top)

        wordmark_bottom = QLabel("SUITE")
        wordmark_bottom.setObjectName("brandWordmarkAccent")
        wordmark_bottom.setFont(display(44, QFont.Weight.DemiBold, 1.0))
        wordmark_bottom.setStyleSheet(
            f"color: {tokens.palette()['text']}; background: transparent;"
        )
        lay.addWidget(wordmark_bottom)

        lay.addSpacing(18)

        statement = QLabel(
            "Estación de análisis forense y respuesta a incidentes.\n"
            "Ingesta, correlación y cadena de custodia en un solo lugar."
        )
        statement.setObjectName("brandStatement")
        statement.setFont(body(10))
        statement.setWordWrap(True)
        statement.setMaximumWidth(430)
        statement.setStyleSheet("background: transparent;")
        lay.addWidget(statement)

        lay.addStretch(2)

        # Manifiesto técnico inferior.
        rule = QFrame()
        rule.setObjectName("brandRule")
        rule.setFixedHeight(1)
        rule.setStyleSheet(f"background-color: {tokens.palette()['line']};")
        lay.addWidget(rule)
        lay.addSpacing(14)

        meta_row = QHBoxLayout()
        meta_row.setSpacing(26)
        for label, value in (
            ("MODO", "LOCAL"),
            ("MOTOR", "SIEM"),
            ("REGISTRO", "SHA-256"),
        ):
            col = QVBoxLayout()
            col.setSpacing(2)
            k = QLabel(label)
            k.setObjectName("loginFooter")
            k.setFont(micro(7, QFont.Weight.DemiBold, 1.4))
            k.setStyleSheet(f"color: {tokens.palette()['text_3']}; background: transparent;")
            v = QLabel(value)
            v.setObjectName("brandMeta")
            v.setFont(mono(9))
            v.setStyleSheet(f"color: {tokens.palette()['text_2']}; background: transparent;")
            col.addWidget(k)
            col.addWidget(v)
            meta_row.addLayout(col)

        meta_row.addStretch()
        version = QLabel("v1.0.0")
        version.setObjectName("brandMeta")
        version.setFont(mono(8))
        version.setStyleSheet(f"color: {tokens.palette()['text_3']}; background: transparent;")
        meta_row.addWidget(version, alignment=Qt.AlignmentFlag.AlignBottom)
        lay.addLayout(meta_row)

        # El overlay sigue el tamaño del lienzo.
        def _resize(_event=None):
            overlay.setGeometry(self._brand_canvas.rect())

        self._brand_canvas.resizeEvent = _resize  # type: ignore[method-assign]
        return self._brand_canvas

    def _build_form(self) -> QWidget:
        panel = QWidget()
        panel.setObjectName("loginPanel")
        panel.setMinimumWidth(400)
        panel.setMaximumWidth(560)
        panel.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)

        outer = QVBoxLayout(panel)
        outer.setContentsMargins(52, 44, 52, 36)
        outer.setSpacing(0)

        # Cabecera de estado.
        status_row = QHBoxLayout()
        access = QLabel("ACCESO AL SISTEMA")
        access.setObjectName("loginSubtitle")
        access.setFont(micro(8, QFont.Weight.DemiBold, 1.4))
        status_row.addWidget(access)
        status_row.addStretch()
        self._system_state = QLabel("●  EN LÍNEA")
        self._system_state.setObjectName("loginFooter")
        self._system_state.setFont(mono(8))
        self._system_state.setStyleSheet(
            f"color: {tokens.palette()['accent']}; background: transparent;"
        )
        status_row.addWidget(self._system_state)
        outer.addLayout(status_row)

        outer.addStretch(2)

        # Título.
        title = QLabel("Iniciar sesión")
        title.setObjectName("loginTitle")
        title.setFont(display(23))
        outer.addWidget(title)
        outer.addSpacing(5)

        subtitle = QLabel("Use sus credenciales de analista para continuar.")
        subtitle.setObjectName("pageDescription")
        subtitle.setFont(body(9))
        outer.addWidget(subtitle)
        outer.addSpacing(22)
        outer.addWidget(HDivider())
        outer.addSpacing(22)

        # Usuario.
        user_lbl = QLabel("USUARIO / ID")
        user_lbl.setObjectName("fieldLabel")
        user_lbl.setFont(micro(7, QFont.Weight.DemiBold, 1.3))
        outer.addWidget(user_lbl)
        outer.addSpacing(6)

        self.username_field = QLineEdit()
        self.username_field.setObjectName("loginInput")
        self.username_field.setPlaceholderText("p. ej. analista")
        self.username_field.setMinimumHeight(46)
        self.username_field.setClearButtonEnabled(False)
        self.username_field.returnPressed.connect(self._on_login)
        self.username_field.addAction(
            icon("user", tokens.palette()["text_3"], 16),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        outer.addWidget(self.username_field)
        outer.addSpacing(16)

        # Contraseña.
        pwd_lbl = QLabel("CONTRASEÑA")
        pwd_lbl.setObjectName("fieldLabel")
        pwd_lbl.setFont(micro(7, QFont.Weight.DemiBold, 1.3))
        outer.addWidget(pwd_lbl)
        outer.addSpacing(6)

        self.password_field = QLineEdit()
        self.password_field.setObjectName("loginInput")
        self.password_field.setPlaceholderText("Ingrese su contraseña")
        self.password_field.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_field.setMinimumHeight(46)
        self.password_field.setFont(mono(10))
        self.password_field.returnPressed.connect(self._on_login)
        self.password_field.addAction(
            icon("lock", tokens.palette()["text_3"], 16),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        self._reveal_action = self.password_field.addAction(
            icon("eye", tokens.palette()["text_3"], 16),
            QLineEdit.ActionPosition.TrailingPosition,
        )
        self._reveal_action.setToolTip("Mostrar u ocultar la contraseña")
        self._reveal_action.triggered.connect(self._toggle_password)
        outer.addWidget(self.password_field)

        # Error.
        outer.addSpacing(12)
        self.error_label = QLabel("")
        self.error_label.setObjectName("loginError")
        self.error_label.setFont(body(9, QFont.Weight.DemiBold))
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        outer.addWidget(self.error_label)

        outer.addSpacing(22)

        # Acción principal.
        self.login_btn = QPushButton("Entrar a la estación")
        self.login_btn.setObjectName("primaryBtn")
        self.login_btn.setMinimumHeight(46)
        self.login_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.login_btn.setFont(display(10, QFont.Weight.DemiBold, 0.4))
        set_button_icon(
            self.login_btn,
            "arrow_right",
            17,
            tokens.palette()["accent_ink"],
        )
        self.login_btn.clicked.connect(self._on_login)
        outer.addWidget(self.login_btn)
        outer.addSpacing(14)
        note = QLabel("Solo personal autorizado. La sesión queda registrada.")
        note.setObjectName("loginFooter")
        note.setFont(body(8))
        note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        note.setWordWrap(True)
        outer.addWidget(note)

        outer.addStretch(3)

        # Pie técnico.
        foot_rule = QFrame()
        foot_rule.setObjectName("hairline")
        foot_rule.setFixedHeight(1)
        foot_rule.setStyleSheet(f"background-color: {tokens.palette()['line']};")
        outer.addWidget(foot_rule)
        outer.addSpacing(12)

        foot = QHBoxLayout()
        lab = QLabel("LABORATORIO INTEGRADOR · 2026")
        lab.setObjectName("loginFooter")
        lab.setFont(micro(7, QFont.Weight.DemiBold, 1.1))
        foot.addWidget(lab)
        foot.addStretch()
        build = QLabel("PYQT6 / SQLITE")
        build.setObjectName("loginFooter")
        build.setFont(mono(8))
        foot.addWidget(build)
        outer.addLayout(foot)

        self._form_panel = panel
        return panel

    # ── Interacción ──────────────────────────────────────────────────────────
    def _play_intro(self) -> None:
        self._brand_canvas.play_scan()
        fade_in(self._form_panel, 420)

    def _toggle_password(self) -> None:
        colors = tokens.palette()
        if self.password_field.echoMode() == QLineEdit.EchoMode.Password:
            self.password_field.setEchoMode(QLineEdit.EchoMode.Normal)
            self._reveal_action.setIcon(icon("eye_off", colors["text_2"], 16))
        else:
            self.password_field.setEchoMode(QLineEdit.EchoMode.Password)
            self._reveal_action.setIcon(icon("eye", colors["text_3"], 16))

    def _on_login(self) -> None:
        user = self.username_field.text().strip()
        pwd = self.password_field.text()
        if not user or not pwd:
            self.show_error("Ingrese usuario y contraseña para continuar.")
            return
        self.set_loading(True)
        self.hide_error()
        self.login_requested.emit(user, pwd)

    def show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(True)
        self.set_loading(False)
        self.password_field.clear()
        self.password_field.setFocus()

    def hide_error(self) -> None:
        self.error_label.setVisible(False)

    def set_loading(self, loading: bool) -> None:
        self.login_btn.setEnabled(not loading)
        self.login_btn.setText("Verificando…" if loading else "Entrar a la estación")
        if loading:
            set_button_icon(self.login_btn, "refresh", 17, tokens.palette()["accent_ink"])
        else:
            set_button_icon(self.login_btn, "arrow_right", 17, tokens.palette()["accent_ink"])
        self.username_field.setEnabled(not loading)
        self.password_field.setEnabled(not loading)
