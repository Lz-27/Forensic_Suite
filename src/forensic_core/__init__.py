"""Núcleo headless de Forensic Suite SOC.

Este paquete **no** debe importar PyQt6, FastAPI ni la capa de escritorio
``app``. La regla se verifica con ``import-linter`` (``importlinter.ini``) y
con una prueba AST en ``tests/unit/test_import_contract.py``.
"""

from __future__ import annotations

__version__ = "2.0.0.dev0"
__all__ = ["__version__"]
