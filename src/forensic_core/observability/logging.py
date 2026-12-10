"""Logging JSON estructurado, ``correlation_id`` y redacción de secretos.

El objetivo es que ningún log —de aplicación, CLI, API o workers— pueda
filtrar contraseñas, tokens, claves de API o claves privadas. La redacción se
aplica en el handler, de modo que cubre también logs de terceros.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, TextIO

from forensic_core.config.settings import ObservabilitySettings, load_settings

_CORRELATION_ID: ContextVar[str | None] = ContextVar("forensic_correlation_id", default=None)

_REDACTED = "***"
_SENSITIVE_KEY = re.compile(
    r"(?i)(?:[A-Za-z0-9_\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|"
    r"authorization|credential|private[_-]?key)[A-Za-z0-9_\-]*)"
)

# El orden importa: primero bloques multilínea, luego patrones puntuales.
_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "-----BEGIN PRIVATE KEY-----***REDACTED***-----END PRIVATE KEY-----",
    ),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+"), "Bearer " + _REDACTED),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]+"), "Basic " + _REDACTED),
    (
        re.compile(
            r"(?i)\b([A-Za-z0-9_\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"authorization|credential)[A-Za-z0-9_\-]*)"
            r"\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
        ),
        r"\1=" + _REDACTED,
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA" + _REDACTED),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "ASIA" + _REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "sk-" + _REDACTED),
    (
        re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
        _REDACTED + "JWT" + _REDACTED,
    ),
)

_JSON_STANDARD_KEYS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "asctime",
        "message",
    }
)


def redact_text(value: str) -> str:
    """Redacta secretos conocidos dentro de un texto libre."""

    result = value
    for pattern, replacement in _REDACTION_RULES:
        result = pattern.sub(replacement, result)
    return result


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Redacta un diccionario de forma recursiva y devuelve una copia."""

    redacted: dict[str, Any] = {}
    for key, value in data.items():
        if _SENSITIVE_KEY.match(str(key)):
            redacted[key] = _REDACTED
        else:
            redacted[key] = _redact_value(value)
    return redacted


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return redact_mapping(value)
    if isinstance(value, (list, tuple, set)):
        return type(value)(_redact_value(item) for item in value)
    return value


def new_correlation_id() -> str:
    """Genera un identificador de correlación corto y criptográficamente seguro."""

    import secrets

    return secrets.token_hex(8)


def get_correlation_id() -> str | None:
    return _CORRELATION_ID.get()


def set_correlation_id(correlation_id: str | None) -> None:
    _CORRELATION_ID.set(correlation_id)


@contextmanager
def correlation_context(correlation_id: str | None = None) -> Iterator[str]:
    """Asocia un ``correlation_id`` a todas las trazas del bloque."""

    value = correlation_id or new_correlation_id()
    token = _CORRELATION_ID.set(value)
    try:
        yield value
    finally:
        _CORRELATION_ID.reset(token)


class RedactionFilter(logging.Filter):
    """Filtro que redacta el mensaje final y los argumentos del registro."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = redact_text(record.msg)
            if record.args:
                record.args = _redact_value(record.args)
        except Exception:  # pragma: no cover - un log nunca debe romper la app
            return True
        return True


class JsonFormatter(logging.Formatter):
    """Formatter de una línea JSON por evento, con correlación y extras."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
            "correlation_id": getattr(record, "correlation_id", None) or get_correlation_id(),
            "module": record.module,
            "line": record.lineno,
        }

        for key, value in record.__dict__.items():
            if key in _JSON_STANDARD_KEYS or key.startswith("_") or key == "correlation_id":
                continue
            payload[key] = _REDACTED if _SENSITIVE_KEY.match(key) else _redact_value(value)

        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))

        return json.dumps(payload, ensure_ascii=False, default=str)


class TextFormatter(logging.Formatter):
    """Formato legible para desarrollo y consola."""

    def __init__(self) -> None:
        super().__init__(
            "[%(asctime)s] [%(levelname)-8s] [%(name)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    def format(self, record: logging.LogRecord) -> str:
        record.correlation_id = getattr(record, "correlation_id", None) or get_correlation_id()
        rendered = super().format(record)
        correlation_id = getattr(record, "correlation_id", None)
        if correlation_id:
            rendered = f"[cid={correlation_id}] {rendered}"
        return rendered


_CONFIGURED = False
_CONFIG_LOCK = threading.Lock()


def configure_logging(
    settings: ObservabilitySettings | None = None,
    *,
    log_dir: Path | None = None,
    force: bool = False,
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configura el logger raíz. Es idempotente salvo ``force=True``."""

    global _CONFIGURED
    with _CONFIG_LOCK:
        root = logging.getLogger()
        if _CONFIGURED and not force:
            return root

        obs = settings or load_settings().observability
        level = getattr(logging, obs.log_level.upper(), logging.INFO)
        root.setLevel(level)

        for handler in list(root.handlers):
            root.removeHandler(handler)
            handler.close()

        formatter: logging.Formatter = JsonFormatter() if obs.log_json else TextFormatter()
        redaction = RedactionFilter() if obs.redact_secrets else None

        console = logging.StreamHandler(stream or sys.stderr)
        console.setLevel(level)
        console.setFormatter(formatter)
        if redaction is not None:
            console.addFilter(redaction)
        root.addHandler(console)

        target_dir = Path(log_dir) if log_dir is not None else None
        if target_dir is None:
            try:
                target_dir = load_settings().resolved_log_dir
            except Exception:  # pragma: no cover - configuración mínima
                target_dir = None

        if target_dir is not None:
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                file_handler = RotatingFileHandler(
                    target_dir / obs.log_file,
                    maxBytes=obs.rotation_max_bytes,
                    backupCount=obs.rotation_backups,
                    encoding="utf-8",
                )
                file_handler.setLevel(logging.DEBUG)
                file_handler.setFormatter(formatter)
                if redaction is not None:
                    file_handler.addFilter(redaction)
                root.addHandler(file_handler)
            except OSError:
                root.warning("No se pudo abrir el fichero de log en %s", target_dir)

        _CONFIGURED = True
        return root


def get_logger(name: str = "forensic_suite") -> logging.Logger:
    """Devuelve un logger configurado; configura el root de forma perezosa."""

    if not _CONFIGURED:
        configure_logging()
    return logging.getLogger(name)
