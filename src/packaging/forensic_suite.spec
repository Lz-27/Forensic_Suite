# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec — Forensic Suite SOC (modo one-folder).

Construir desde la raíz del proyecto:

    python tools/build.py

No incluye dependencias opcionales pesadas (YARA, WeasyPrint, PyQt6 WebEngine);
se añadirán en sus fases con extras y hooks propios.
"""

import os

from PyInstaller.utils.hooks import collect_data_files

ROOT = os.path.abspath(os.path.join(SPECPATH, os.pardir))  # noqa: F821

datas = []
datas += collect_data_files("app")
datas += collect_data_files("forensic_core")
datas += [(os.path.join(ROOT, "assets"), "assets")]

a = Analysis(
    [os.path.join(ROOT, "main.py")],
    pathex=[ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "mypy", "ruff", "bandit"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ForensicSuiteSOC",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="ForensicSuiteSOC",
)
