"""Logging JSON, correlación y redacción de secretos."""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest
from forensic_core.observability.logging import (
    JsonFormatter,
    RedactionFilter,
    correlation_context,
    get_correlation_id,
    new_correlation_id,
    redact_mapping,
    redact_text,
)

pytestmark = pytest.mark.unit


def _capture(message: str, *args: object) -> dict[str, object]:
    stream = io.StringIO()
    logger = logging.getLogger("tests.capture")
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactionFilter())
    logger.addHandler(handler)
    with correlation_context("cid-test-123"):
        logger.info(message, *args)
    return json.loads(stream.getvalue().strip())


def test_redact_text_common_secrets() -> None:
    assert "hunter2" not in redact_text("password=hunter2 user=analyst")
    assert "abc.def.ghi" not in redact_text("Authorization: Bearer abc.def.ghi")
    assert "AKIAABCDEFGHIJKLMNOP" not in redact_text("key=AKIAABCDEFGHIJKLMNOP")
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123" not in redact_text(
        "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"
    )


def test_redact_text_private_key_block() -> None:
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    redacted = redact_text(text)
    assert "MIIEowIBAAKCAQEA" not in redacted
    assert "REDACTED" in redacted


def test_redact_mapping_nested() -> None:
    payload = {
        "user": "analyst",
        "password": "hunter2",
        "nested": {"api_key": "sk-secret-value-1234567890", "note": "Bearer abc.def"},
    }
    redacted = redact_mapping(payload)
    assert redacted["password"] == "***"
    assert redacted["nested"]["api_key"] == "***"
    assert "abc.def" not in redacted["nested"]["note"]


def test_json_formatter_includes_correlation_and_redacts() -> None:
    payload = _capture("login falló para password=hunter2 y token=abc123")
    assert payload["correlation_id"] == "cid-test-123"
    assert payload["level"] == "INFO"
    assert "hunter2" not in payload["message"]
    assert "abc123" not in payload["message"]
    assert payload["ts"].endswith("+00:00")


def test_json_formatter_includes_extra_fields_redacted() -> None:
    stream = io.StringIO()
    logger = logging.getLogger("tests.capture-extra")
    logger.handlers.clear()
    logger.propagate = False
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactionFilter())
    logger.addHandler(handler)
    logger.info("evento", extra={"password": "hunter2", "user": "analyst"})
    payload = json.loads(stream.getvalue().strip())
    assert payload["password"] == "***"
    assert payload["user"] == "analyst"


def test_correlation_context_restores_previous_value() -> None:
    assert get_correlation_id() is None
    with correlation_context("abc"):
        assert get_correlation_id() == "abc"
        with correlation_context("def"):
            assert get_correlation_id() == "def"
        assert get_correlation_id() == "abc"
    assert get_correlation_id() is None
    assert len(new_correlation_id()) == 16


def test_configure_logging_in_subprocess(tmp_path: Path, project_root: Path) -> None:
    output = tmp_path / "console.jsonl"
    script = f"""
import json
from pathlib import Path
from forensic_core.config.settings import ObservabilitySettings
from forensic_core.observability.logging import configure_logging, correlation_context, get_logger

out = Path({str(output)!r})
stream = out.open("w", encoding="utf-8")
configure_logging(
    ObservabilitySettings(log_json=True, log_level="INFO", log_dir=out.parent, log_file="file.log"),
    log_dir=out.parent,
    force=True,
    stream=stream,
)
with correlation_context("cid-sub"):
    get_logger("demo").info("token=supersecret user=analyst")
stream.close()
"""
    subprocess.run([sys.executable, "-c", script], cwd=project_root, check=True)
    content = output.read_text(encoding="utf-8").strip()
    payload = json.loads(content)
    assert payload["correlation_id"] == "cid-sub"
    assert "supersecret" not in content
    log_file = tmp_path / "file.log"
    assert log_file.is_file()
    assert "supersecret" not in log_file.read_text(encoding="utf-8")
