"""
Forensic Suite SOC — Tokens de diseño y tipografía
====================================================
Fuente única de verdad para color y tipografía en Python (los QSS son el espejo
visual). Evita duplicar hex sueltos en las vistas.
"""

from __future__ import annotations

from PyQt6.QtGui import QFont

# ─── Familias tipográficas ────────────────────────────────────────────────────
DISPLAY_FAMILY = "Bahnschrift"  # voz de instrumento / señalización técnica
BODY_FAMILY = "Segoe UI Variable Text"  # lectura cómoda en densidades altas
MONO_FAMILY = "Cascadia Mono"  # evidencia: hashes, rutas, IDs, logs


class _Font(QFont):
    """QFont con letter-spacing expresado en píxeles."""

    def __init__(
        self,
        family: str,
        size: int,
        weight: QFont.Weight = QFont.Weight.Normal,
        spacing: float = 0.0,
        uppercase: bool = False,
    ):
        super().__init__(family, size)
        self.setWeight(weight)
        if spacing:
            self.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
        if uppercase:
            self.setCapitalization(QFont.Capitalization.AllUppercase)


def display(
    size: int = 18, weight: QFont.Weight = QFont.Weight.DemiBold, spacing: float = 0.2
) -> QFont:
    return _Font(DISPLAY_FAMILY, size, weight, spacing)


def body(size: int = 10, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    return _Font(BODY_FAMILY, size, weight)


def mono(size: int = 9, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    return _Font(MONO_FAMILY, size, weight)


def micro(
    size: int = 7, weight: QFont.Weight = QFont.Weight.DemiBold, spacing: float = 1.1
) -> QFont:
    """Etiqueta de instrumento: mayúsculas, tracking amplio, tamaño pequeño."""
    f = _Font(DISPLAY_FAMILY, size, weight, spacing, uppercase=True)
    return f


# ─── Paletas ──────────────────────────────────────────────────────────────────
# Cada paleta incluye superficies, tinta y acentos. El acento primario es
# verdigris (verificación / interacción); el ámbar es "evidencia / atención".
PALETTES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0A0E11",
        "bg_alt": "#0D1317",
        "surface": "#11181D",
        "surface_2": "#162026",
        "surface_3": "#1B272E",
        "line": "#23323A",
        "line_strong": "#33474F",
        "text": "#E8EFEC",
        "text_2": "#93A6A0",
        "text_3": "#657871",
        "accent": "#5AD7BE",
        "accent_dim": "#2F8E7E",
        "accent_hover": "#74E3CD",
        "accent_ink": "#04110D",
        "accent_soft": "rgba(90, 215, 190, 22)",
        "amber": "#E7B563",
        "amber_dim": "#8A6A2E",
        "amber_soft": "rgba(231, 181, 99, 18)",
        "danger": "#F0616A",
        "danger_dim": "#8E343B",
        "danger_soft": "rgba(240, 97, 106, 20)",
        "success": "#5AD7BE",
        "warning": "#E7B563",
        "info": "#8FB8DE",
        "chart_bar": "#5AD7BE",
        "chart_bar2": "#E7B563",
        "chart_grid": "#23323A",
        "log_bg": "#070B0D",
        "log_text": "#9FE8D8",
        "selection": "#1E4A42",
    },
    "light": {
        "bg": "#F2F0EA",
        "bg_alt": "#EDEBE4",
        "surface": "#FBFAF6",
        "surface_2": "#F5F3ED",
        "surface_3": "#ECE9E0",
        "line": "#D9D4C7",
        "line_strong": "#BDB7A7",
        "text": "#171C1B",
        "text_2": "#5B6662",
        "text_3": "#7E8A85",
        "accent": "#147D6D",
        "accent_dim": "#0E5A4E",
        "accent_hover": "#1A9683",
        "accent_ink": "#F7FFFD",
        "accent_soft": "rgba(20, 125, 109, 18)",
        "amber": "#9A6A17",
        "amber_dim": "#6E4B10",
        "amber_soft": "rgba(154, 106, 23, 16)",
        "danger": "#B4323C",
        "danger_dim": "#7E222A",
        "danger_soft": "rgba(180, 50, 60, 16)",
        "success": "#147D6D",
        "warning": "#9A6A17",
        "info": "#2F5F8A",
        "chart_bar": "#147D6D",
        "chart_bar2": "#B08A3E",
        "chart_grid": "#D9D4C7",
        "log_bg": "#121817",
        "log_text": "#8CD9C6",
        "selection": "#CFE8E1",
    },
    "navy": {
        "bg": "#08111C",
        "bg_alt": "#0B1624",
        "surface": "#0E1B2A",
        "surface_2": "#122335",
        "surface_3": "#172C41",
        "line": "#1F3A52",
        "line_strong": "#2E5473",
        "text": "#E4EDF5",
        "text_2": "#8FA7BC",
        "text_3": "#627C92",
        "accent": "#6FD3C7",
        "accent_dim": "#2E8C83",
        "accent_hover": "#87E0D5",
        "accent_ink": "#04100F",
        "accent_soft": "rgba(111, 211, 199, 22)",
        "amber": "#E8B768",
        "amber_dim": "#8A6A2E",
        "amber_soft": "rgba(232, 183, 104, 18)",
        "danger": "#F26B73",
        "danger_dim": "#8E343B",
        "danger_soft": "rgba(242, 107, 115, 20)",
        "success": "#6FD3C7",
        "warning": "#E8B768",
        "info": "#8FB8DE",
        "chart_bar": "#6FD3C7",
        "chart_bar2": "#E8B768",
        "chart_grid": "#1F3A52",
        "log_bg": "#050B12",
        "log_text": "#9FE8D8",
        "selection": "#1B4650",
    },
}

SEVERITY_PALETTE: dict[str, dict[str, str]] = {
    "dark": {"Crítico": "#F0616A", "Alto": "#E7B563", "Medio": "#D7C98A", "Bajo": "#5AD7BE"},
    "light": {"Crítico": "#B4323C", "Alto": "#9A6A17", "Medio": "#7A6516", "Bajo": "#147D6D"},
    "navy": {"Crítico": "#F26B73", "Alto": "#E8B768", "Medio": "#D7C98A", "Bajo": "#6FD3C7"},
}

_THEME_KEY = {"light": "light", "dark": "dark", "navy": "navy"}


def palette(theme: str | None = None) -> dict[str, str]:
    """Paleta activa según el tema del ThemeManager."""
    if theme is None:
        try:
            from app.ui.themes.theme_manager import ThemeManager

            theme = ThemeManager.current().value
        except Exception:
            theme = "dark"
    return PALETTES.get(_THEME_KEY.get(str(theme), "dark"), PALETTES["dark"])


def severity_colors(theme: str | None = None) -> dict[str, str]:
    if theme is None:
        try:
            from app.ui.themes.theme_manager import ThemeManager

            theme = ThemeManager.current().value
        except Exception:
            theme = "dark"
    return SEVERITY_PALETTE.get(str(theme), SEVERITY_PALETTE["dark"])


def mpl_theme(theme: str | None = None) -> dict[str, str]:
    """Colores para Matplotlib derivados de la paleta."""
    p = palette(theme)
    return {
        "bg": p["surface"],
        "fg": p["text_2"],
        "grid": p["chart_grid"],
        "accent": p["accent"],
        "bar": p["chart_bar"],
        "bar2": p["chart_bar2"],
        "text": p["text"],
    }
