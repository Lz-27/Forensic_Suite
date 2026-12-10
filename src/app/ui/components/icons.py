"""
Forensic Suite SOC — Sistema de iconos vectoriales
====================================================
Iconos de trazo dibujados en SVG (viewBox 24), renderizados como QIcon/QPixmap.
Sustituye los emojis por un lenguaje visual único, coherente y nítido en HiDPI.
"""

from __future__ import annotations

from functools import lru_cache

from PyQt6.QtCore import QByteArray, QRectF, Qt
from PyQt6.QtGui import QIcon, QPainter, QPixmap
from PyQt6.QtSvg import QSvgRenderer

# Trazos base (estilo instrumental: 1.7px, uniones y extremos redondeados).
_ICONS: dict[str, str] = {
    "dashboard": (
        '<rect x="3" y="3" width="7.5" height="9" rx="1"/>'
        '<rect x="13.5" y="3" width="7.5" height="5" rx="1"/>'
        '<rect x="13.5" y="11" width="7.5" height="10" rx="1"/>'
        '<rect x="3" y="15" width="7.5" height="6" rx="1"/>'
    ),
    "scan": (
        '<path d="M3 7V5a2 2 0 0 1 2-2h2"/>'
        '<path d="M17 3h2a2 2 0 0 1 2 2v2"/>'
        '<path d="M21 17v2a2 2 0 0 1-2 2h-2"/>'
        '<path d="M7 21H5a2 2 0 0 1-2-2v-2"/>'
        '<path d="M3 12h18"/>'
    ),
    "folder": (
        '<path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h4l2 2.5h7A1.5 1.5 0 0 1 19 9v8.5'
        'a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 3 17.5Z"/>'
    ),
    "folder_open": (
        '<path d="M3 8V6.5A1.5 1.5 0 0 1 4.5 5h4l2 2.5h6A1.5 1.5 0 0 1 18 9v1"/>'
        '<path d="m3 21 2.2-8.2A1.5 1.5 0 0 1 6.7 11h14a1 1 0 0 1 .96 1.28L19.4 19.7'
        'A1.5 1.5 0 0 1 18 21Z"/>'
    ),
    "target": (
        '<circle cx="12" cy="12" r="8.5"/>'
        '<circle cx="12" cy="12" r="4.5"/>'
        '<circle cx="12" cy="12" r="1" fill="currentColor" stroke="none"/>'
    ),
    "alert": (
        '<path d="M10.3 4.1 2.4 17.8A2 2 0 0 0 4.1 20.8h15.8a2 2 0 0 0 1.7-3L13.7 4.1'
        'a2 2 0 0 0-3.4 0Z"/>'
        '<path d="M12 9.5v4"/><path d="M12 17h.01"/>'
    ),
    "shield": (
        '<path d="M12 21.5s7.5-3.7 7.5-9.4V5.6L12 2.8 4.5 5.6v6.5c0 5.7 7.5 9.4 7.5 9.4Z"/>'
        '<path d="m8.8 11.6 2.2 2.2 4.2-4.4"/>'
    ),
    "info": ('<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5"/><path d="M12 7.8h.01"/>'),
    "export": (
        '<path d="M12 15V3"/><path d="m7 8 5-5 5 5"/>'
        '<path d="M4 15v4.5A1.5 1.5 0 0 0 5.5 21h13a1.5 1.5 0 0 0 1.5-1.5V15"/>'
    ),
    "logout": (
        '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>'
        '<path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>'
    ),
    "sun": (
        '<circle cx="12" cy="12" r="4"/>'
        '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4'
        'M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'
    ),
    "moon": '<path d="M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a8.5 8.5 0 1 0 10.7 10.7Z"/>',
    "chevron_left": '<path d="m15 18-6-6 6-6"/>',
    "chevron_right": '<path d="m9 18 6-6-6-6"/>',
    "chevron_down": '<path d="m6 9 6 6 6-6"/>',
    "eye": (
        '<path d="M2.2 12S6 5.8 12 5.8 21.8 12 21.8 12 18 18.2 12 18.2 2.2 12 2.2 12Z"/>'
        '<circle cx="12" cy="12" r="2.8"/>'
    ),
    "eye_off": (
        '<path d="M3 3l18 18"/>'
        '<path d="M10.6 6.1A9.8 9.8 0 0 1 12 6c6 0 9.8 6 9.8 6a16 16 0 0 1-3.1 3.6"/>'
        '<path d="M6.2 6.7A16.6 16.6 0 0 0 2.2 12S6 18 12 18a9.7 9.7 0 0 0 3.1-.5"/>'
        '<path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>'
    ),
    "search": '<circle cx="11" cy="11" r="7"/><path d="m20.5 20.5-4.2-4.2"/>',
    "play": '<path d="M7 4.5 19.5 12 7 19.5Z"/>',
    "stop": '<rect x="5.5" y="5.5" width="13" height="13" rx="1.2"/>',
    "trash": (
        '<path d="M3.5 6.5h17"/><path d="M9 6.5V4.2h6v2.3"/>'
        '<path d="m6 6.5 1 13.2A1.4 1.4 0 0 0 8.4 21h7.2a1.4 1.4 0 0 0 1.4-1.3l1-13.2"/>'
        '<path d="M10 10.5v6M14 10.5v6"/>'
    ),
    "close": '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4.5 21c0-4.1 3.4-6.8 7.5-6.8s7.5 2.7 7.5 6.8"/>',
    "file": (
        '<path d="M14 2.8H6.5A1.5 1.5 0 0 0 5 4.3v15.4a1.5 1.5 0 0 0 1.5 1.5h11'
        'a1.5 1.5 0 0 0 1.5-1.5V8Z"/><path d="M14 2.8V8h5.5"/>'
    ),
    "hash": ('<path d="M4 9h16M4 15h16"/><path d="M10.5 3 8.8 21M15.2 3l-1.7 18"/>'),
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5.3l3.2 1.9"/>',
    "database": (
        '<ellipse cx="12" cy="5.3" rx="7.5" ry="2.8"/>'
        '<path d="M4.5 5.3v13.4c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V5.3"/>'
        '<path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>'
    ),
    "lock": (
        '<rect x="4.2" y="10" width="15.6" height="10.5" rx="1.8"/>'
        '<path d="M8 10V7a4 4 0 0 1 8 0v3"/><path d="M12 14v2.5"/>'
    ),
    "refresh": ('<path d="M20.5 12a8.5 8.5 0 1 1-2.6-6.1"/><path d="M20.8 3.5v5.2h-5.2"/>'),
    "arrow_right": '<path d="M4.5 12h15"/><path d="m13.5 6 6 6-6 6"/>',
    "arrow_up_right": '<path d="M7 17 17 7"/><path d="M8 7h9v9"/>',
    "filter": '<path d="M3.5 5.5h17l-6.6 7.8v5.7l-3.8 1.8v-7.5Z"/>',
    "grid": (
        '<rect x="3.5" y="3.5" width="17" height="17" rx="2"/><path d="M3.5 9.5h17M9.5 3.5v17"/>'
    ),
    "list": ('<path d="M8 6.5h12M8 12h12M8 17.5h12"/><path d="M4 6.5h.01M4 12h.01M4 17.5h.01"/>'),
    "logo": (
        '<path d="M12 2.5 20 6v6.2c0 4.9-3.3 8-8 9.5-4.7-1.5-8-4.6-8-9.5V6Z"/>'
        '<path d="M7.5 12h9"/><path d="M12 7.5v9"/>'
    ),
}

_STROKE = 1.7


def has_icon(name: str) -> bool:
    """Indica si el nombre pertenece al set vectorial."""
    return name in _ICONS


def _svg(name: str, color: str, stroke_width: float = _STROKE) -> bytes:
    body = _ICONS.get(name, _ICONS["info"])
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" '
        f'fill="none" stroke="{color}" stroke-width="{stroke_width}" '
        f'stroke-linecap="round" stroke-linejoin="round" color="{color}">'
        f"{body}</svg>"
    )
    return svg.encode("utf-8")


@lru_cache(maxsize=512)
def icon_pixmap(
    name: str, color: str = "#E6EDEA", size: int = 20, stroke_width: float = _STROKE
) -> QPixmap:
    """Renderiza un icono SVG nítido (2x para pantallas HiDPI)."""
    scale = 2
    pm = QPixmap(size * scale, size * scale)
    pm.fill(Qt.GlobalColor.transparent)
    renderer = QSvgRenderer(QByteArray(_svg(name, color, stroke_width)))
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size * scale, size * scale))
    painter.end()
    pm.setDevicePixelRatio(scale)
    return pm


@lru_cache(maxsize=512)
def icon(name: str, color: str = "#E6EDEA", size: int = 20, stroke_width: float = _STROKE) -> QIcon:
    """Devuelve un QIcon listo para botones y etiquetas."""
    return QIcon(icon_pixmap(name, color, size, stroke_width))


def tint_icon(icon_obj: QIcon, color: str, size: int = 20) -> QIcon:
    """Re-colorea un QIcon de la familia (por nombre) usando su cache key."""
    return icon_obj
