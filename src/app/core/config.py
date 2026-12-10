"""
Forensic Suite SOC — Módulo Core: Configuración
================================================
Carga variables de entorno desde .env y expone configuración centralizada.
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

# Directorio raíz del proyecto
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Cargar variables de entorno
load_dotenv(BASE_DIR / ".env")


class AppConfig:
    """Configuración global de la aplicación. Singleton por convención de módulo."""

    APP_NAME: str = os.getenv("APP_NAME", "Forensic Suite SOC")
    APP_VERSION: str = os.getenv("APP_VERSION", "1.0.0")
    DEBUG: bool = os.getenv("DEBUG", "False").lower() == "true"

    # Rutas
    BASE_DIR: Path = BASE_DIR
    DEFAULT_EVIDENCE_PATH: Path = BASE_DIR / os.getenv("DEFAULT_EVIDENCE_PATH", "evidencias")
    DEFAULT_EXPORT_PATH: Path = BASE_DIR / os.getenv("DEFAULT_EXPORT_PATH", "exports")
    DB_PATH: Path = BASE_DIR / os.getenv("DB_PATH", "data/forensic_suite.db")

    # Seguridad
    SECRET_KEY: str = os.getenv("SECRET_KEY", "CHANGE_ME")
    BCRYPT_ROUNDS: int = int(os.getenv("BCRYPT_ROUNDS", "12"))

    # Análisis
    MAX_FILES_PER_BATCH: int = int(os.getenv("MAX_FILES_PER_BATCH", "10000"))
    HASH_CHUNK_SIZE: int = int(os.getenv("HASH_CHUNK_SIZE", "8192"))

    @classmethod
    def ensure_dirs(cls) -> None:
        """Crea directorios necesarios si no existen."""
        for path in [cls.DEFAULT_EVIDENCE_PATH, cls.DEFAULT_EXPORT_PATH, cls.DB_PATH.parent]:
            path.mkdir(parents=True, exist_ok=True)


config = AppConfig()
config.ensure_dirs()
