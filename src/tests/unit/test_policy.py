"""F1-02: política de contraseñas, expiración y bloqueo por intentos."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.security.policy import (
    LockoutPolicy,
    LockoutState,
    PasswordPolicy,
    evaluate_lockout,
    register_failure,
    register_success,
)

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
STRONG = "CorrectHorse-Battery-2026!"


def test_strong_password_passes() -> None:
    assessment = PasswordPolicy().assess(STRONG, username="analista")
    assert assessment.valid is True
    assert assessment.errors == ()
    assert assessment.score >= 3
    assert assessment.entropy_bits > 70


@pytest.mark.parametrize(
    ("password", "fragment"),
    [
        ("Corta1!", "al menos 12"),
        ("correcthorsebattery", "mayúscula"),
        ("CORRECTHORSEBATTERY", "minúscula"),
        ("CorrectHorseBattery", "dígito"),
        ("CorrectHorseBattery1", "símbolo"),
        ("password", "comunes"),
        ("Aaaa-2026-2026", "tres veces"),
    ],
)
def test_policy_rejects_weak_passwords(password: str, fragment: str) -> None:
    assessment = PasswordPolicy(min_length=12).assess(password)
    assert assessment.valid is False
    assert any(fragment in error for error in assessment.errors), assessment.errors


def test_policy_rejects_username_and_configurable_rules() -> None:
    assessment = PasswordPolicy().assess("Analista-Seguro-2026!", username="analista")
    assert assessment.valid is False
    assert any("nombre de usuario" in error for error in assessment.errors)

    relaxed = PasswordPolicy(
        min_length=8,
        require_upper=False,
        require_symbol=False,
        forbid_common=False,
        forbid_username=False,
    )
    assert relaxed.assess("simple123").valid is True


def test_score_is_zero_when_invalid() -> None:
    assert PasswordPolicy().assess("corta").score == 0


def test_password_expiration() -> None:
    policy = PasswordPolicy(max_age_days=90)
    assert policy.is_expired(NOW - timedelta(days=89), now=NOW) is False
    assert policy.is_expired(NOW - timedelta(days=91), now=NOW) is True
    assert policy.is_expired(None, now=NOW) is False


def test_lockout_blocks_at_fifth_failure() -> None:
    policy = LockoutPolicy(max_attempts=5, lockout_minutes=15)
    state = LockoutState()

    for _ in range(4):
        state = register_failure(state, now=NOW, policy=policy)
        assert state.is_locked(NOW) is False

    state = register_failure(state, now=NOW, policy=policy)
    assert state.failed_attempts == 5
    assert state.is_locked(NOW) is True
    assert state.remaining_seconds(NOW) == 15 * 60
    assert state.is_locked(NOW + timedelta(minutes=14)) is True
    assert state.is_locked(NOW + timedelta(minutes=15)) is False


def test_lockout_decision_matches_state() -> None:
    policy = LockoutPolicy(max_attempts=3, lockout_minutes=10)
    state = LockoutState(failed_attempts=2)
    decision = evaluate_lockout(state, now=NOW, policy=policy)
    assert decision.locked is False
    assert decision.attempts_left == 1

    locked = register_failure(state, now=NOW, policy=policy)
    decision = evaluate_lockout(locked, now=NOW, policy=policy)
    assert decision.locked is True
    assert decision.remaining_seconds == 600
    assert decision.attempts_left == 0


def test_success_resets_lockout() -> None:
    reset = register_success()
    assert reset == LockoutState()
    assert evaluate_lockout(reset, now=NOW).locked is False


def test_naive_datetimes_are_treated_as_utc() -> None:
    state = LockoutState(locked_until=datetime(2026, 1, 1, 12, 15))
    assert state.is_locked(datetime(2026, 1, 1, 12, 10)) is True
    assert state.is_locked(datetime(2026, 1, 1, 12, 16)) is False


def test_invalid_lockout_policy() -> None:
    with pytest.raises(ValueError):
        LockoutPolicy(max_attempts=0)
    with pytest.raises(ValueError):
        LockoutPolicy(lockout_minutes=0)
