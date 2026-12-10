"""Logger centralizado del adaptador de escritorio.

Delega en ``forensic_core.observability.logging`` para compartir el mismo
formato estructurado, la redacción de secretos y el ``correlation_id`` con la
CLI y la API. En desarrollo se mantiene formato de texto legible; con
``FORENSIC_OBSERVABILITY__LOG_JSON=true`` o perfil ``prod`` se emite JSON.
"""

from __future__ import annotations

import logging
import os

from forensic_core.config import load_settings
from forensic_core.observability.logging import configure_logging
from forensic_core.observability.logging import get_logger as _core_get_logger

from app.core.config import config


def _observability():
    settings = load_settings()
    observation = settings.observability
    if config.DEBUG:
        observation.log_level = "DEBUG"
    override = os.getenv("FORENSIC_LOG_JSON")
    if override is not None:
        observation.log_json = override.strip().lower() in {"1", "true", "yes", "on"}
    return observation


configure_logging(
    _observability(),
    log_dir=config.BASE_DIR / "logs",
)


def get_logger(name: str = "forensic_suite") -> logging.Logger:
    """Retorna un logger configurado con redacción y correlación."""

    return _core_get_logger(name)


app_logger = get_logger("forensic_suite")
