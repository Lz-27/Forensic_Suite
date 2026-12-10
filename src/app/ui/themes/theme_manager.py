"""
Forensic Suite SOC — ThemeManager
===================================
Un único QSS maestro (base.qss) con tokens de color resueltos desde
`tokens.py`. Añadir un tema = añadir una paleta, no duplicar 600 líneas.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtGui import QColor, QPalette
from PyQt6.QtWidgets import QApplication

from app.core.constants import Theme
from app.core.logger import get_logger
from app.ui.themes.tokens import PALETTES, mpl_theme

logger = get_logger("ui.theme_manager")

THEMES_DIR = Path(__file__).parent
MASTER_QSS = THEMES_DIR / "base.qss"

# Archivos legados: se conservan como referencia, pero el tema activo se
# compone desde base.qss + paleta.
LEGACY_THEME_FILES = {
    Theme.DARK: THEMES_DIR / "dark.qss",
    Theme.LIGHT: THEMES_DIR / "light.qss",
    Theme.NAVY: THEMES_DIR / "navy.qss",
}

THEME_LABELS = {
    Theme.DARK: "Dark",
    Theme.LIGHT: "Light",
    Theme.NAVY: "Navy",
}

THEME_ICONS = {
    Theme.DARK: "moon",
    Theme.LIGHT: "sun",
    Theme.NAVY: "moon",
}

# Compatibilidad con imports previos.
THEME_MPL_COLORS = {theme: mpl_theme(theme.value) for theme in Theme}


def compose_qss(theme: Theme) -> str:
    """Carga la hoja maestra y sustituye los tokens de la paleta."""
    template = MASTER_QSS.read_text(encoding="utf-8")
    palette = PALETTES.get(theme.value, PALETTES["dark"])
    for key, value in palette.items():
        template = template.replace("{{" + key + "}}", value)
    return template


class ThemeManager:
    """Gestiona la carga y aplicación de temas QSS."""

    _current: Theme = Theme.DARK

    @classmethod
    def apply(cls, theme: Theme, app: QApplication | None = None) -> None:
        try:
            stylesheet = compose_qss(theme)
            target = app or QApplication.instance()
            if not target:
                logger.warning("No hay instancia de QApplication disponible")
                return

            target.setStyleSheet(stylesheet)

            # Roles de paleta que QSS no cubre (placeholder, foco, selección).
            palette = PALETTES[theme.value]
            qpal = target.palette()
            qpal.setColor(QPalette.ColorRole.PlaceholderText, QColor(palette["text_3"]))
            qpal.setColor(QPalette.ColorRole.Highlight, QColor(palette["selection"]))
            qpal.setColor(QPalette.ColorRole.HighlightedText, QColor(palette["text"]))
            qpal.setColor(QPalette.ColorRole.Window, QColor(palette["bg"]))
            qpal.setColor(QPalette.ColorRole.Base, QColor(palette["surface"]))
            qpal.setColor(QPalette.ColorRole.Text, QColor(palette["text"]))
            qpal.setColor(QPalette.ColorRole.WindowText, QColor(palette["text"]))
            target.setPalette(qpal)

            cls._current = theme
            logger.info(f"Tema aplicado: {theme.value}")
        except Exception as e:
            logger.error(f"Error aplicando tema {theme}: {e}")

    @classmethod
    def current(cls) -> Theme:
        return cls._current

    @classmethod
    def palette(cls) -> dict[str, str]:
        return PALETTES.get(cls._current.value, PALETTES["dark"])

    @classmethod
    def mpl_colors(cls) -> dict:
        return mpl_theme(cls._current.value)

    @classmethod
    def cycle_next(cls) -> Theme:
        themes = list(Theme)
        idx = themes.index(cls._current)
        return themes[(idx + 1) % len(themes)]
