"""F1-03: TOTP, códigos de recuperación y cifrado de secretos."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from forensic_core.security.totp import (
    RecoveryCodeSet,
    SecretBox,
    TotpConfig,
    TotpManager,
    generate_recovery_codes,
    hash_recovery_codes,
    render_qr_png,
)

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _manager() -> tuple[TotpManager, SecretBox]:
    box = SecretBox(SecretBox.generate_key())
    return (
        TotpManager(
            config=TotpConfig(issuer="Forensic Suite SOC", valid_window=1),
            secret_box=box,
        ),
        box,
    )


def test_secret_box_roundtrip_and_wrong_key() -> None:
    box = SecretBox.from_master_secret("clave-maestra-de-pruebas-2026")
    token = box.encrypt("JBSWY3DPEHPK3PXP")

    assert token != "JBSWY3DPEHPK3PXP"
    assert box.decrypt(token) == "JBSWY3DPEHPK3PXP"

    other = SecretBox(SecretBox.generate_key())
    with pytest.raises(ValueError):
        other.decrypt(token)

    with pytest.raises(ValueError):
        box.decrypt("token-corrupto")


def test_secret_box_rejects_short_master_secret_and_bad_key() -> None:
    with pytest.raises(ValueError):
        SecretBox.from_master_secret("corta")
    with pytest.raises(ValueError):
        SecretBox("no-es-una-clave-fernet")


def test_enrollment_encrypts_secret_and_builds_qr() -> None:
    manager, box = _manager()
    result = manager.enroll("analista@example.com", recovery_count=5)

    assert result.secret
    assert result.encrypted_secret != result.secret
    assert box.decrypt(result.encrypted_secret) == result.secret
    assert "otpauth://totp/" in result.provisioning_uri
    assert "Forensic" in result.provisioning_uri
    assert result.qr_png.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(result.recovery_codes) == 5
    assert len(result.recovery_hashes) == 5
    assert all(code not in result.recovery_hashes for code in result.recovery_codes)


def test_enrollment_requires_secret_box() -> None:
    manager = TotpManager()
    with pytest.raises(ValueError, match="SecretBox"):
        manager.enroll("analista")


def test_totp_verification_window_and_replay() -> None:
    manager, _ = _manager()
    secret = pyotp.random_base32()
    code = manager.current_code(secret, at=NOW)

    assert manager.verify(secret, code, at=NOW).valid is True

    previous = manager.current_code(secret, at=NOW - timedelta(seconds=30))
    assert manager.verify(secret, previous, at=NOW).valid is True

    stale = manager.current_code(secret, at=NOW - timedelta(minutes=5))
    assert manager.verify(secret, stale, at=NOW).valid is False

    first = manager.verify(secret, code, at=NOW)
    assert first.counter is not None
    replay = manager.verify(secret, code, at=NOW, last_counter=first.counter)
    assert replay.valid is False
    assert replay.replay is True


def test_totp_rejects_malformed_codes() -> None:
    manager, _ = _manager()
    secret = pyotp.random_base32()
    assert manager.verify(secret, "", at=NOW).valid is False
    assert manager.verify(secret, "12345", at=NOW).valid is False
    assert manager.verify(secret, "abcdef", at=NOW).valid is False


def test_recovery_codes_are_unique_and_consumed_once() -> None:
    codes = generate_recovery_codes(10)
    assert len(set(codes)) == 10
    assert all("-" in code for code in codes)

    store = RecoveryCodeSet(hash_recovery_codes(codes))
    first = codes[0].upper().replace("-", " ")

    valid, remaining = store.verify_and_consume(first)
    assert valid is True
    assert remaining.remaining == 9

    reused, unchanged = remaining.verify_and_consume(codes[0])
    assert reused is False
    assert unchanged.remaining == 9

    invalid, unchanged = store.verify_and_consume("00000-00000")
    assert invalid is False
    assert unchanged.remaining == 10


def test_invalid_totp_configuration() -> None:
    with pytest.raises(ValueError):
        TotpConfig(digits=5)
    with pytest.raises(ValueError):
        TotpConfig(interval=10)
    with pytest.raises(ValueError):
        TotpConfig(valid_window=-1)
    with pytest.raises(ValueError):
        generate_recovery_codes(0)


def test_render_qr_png_is_deterministic_png() -> None:
    png = render_qr_png("otpauth://totp/demo?secret=ABC")
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(png) > 100
