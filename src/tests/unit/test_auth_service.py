"""F1-02: autenticación, lockout configurable, rehash y auditoría."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.security.auth_service import (
    AuthService,
    AuthStatus,
    CredentialRecord,
    SecurityEventRecord,
)
from forensic_core.security.passwords import PasswordHasher, legacy_hash
from forensic_core.security.policy import LockoutPolicy, LockoutState, PasswordPolicy

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
PASSWORD = "CorrectHorse-Battery-2026!"


class FakeClock:
    def __init__(self, moment: datetime) -> None:
        self.moment = moment

    def now(self) -> datetime:
        return self.moment

    def utc_now(self) -> datetime:
        return self.moment

    def advance(self, **kwargs: float) -> None:
        self.moment += timedelta(**kwargs)


class FakeRepository:
    def __init__(self, records: list[CredentialRecord] | None = None) -> None:
        self.records = {record.username: record for record in records or []}
        self.events: list[SecurityEventRecord] = []

    def find_by_username(self, username: str) -> CredentialRecord | None:
        return self.records.get(username)

    def update_password_hash(
        self,
        user_id: int,
        password_hash: str,
        *,
        changed_at: datetime,
        must_change: bool,
    ) -> None:
        for username, record in self.records.items():
            if record.user_id == user_id:
                self.records[username] = replace(
                    record,
                    password_hash=password_hash,
                    password_changed_at=changed_at,
                    must_change_password=must_change,
                )

    def update_lockout(self, user_id: int, state: LockoutState) -> None:
        for username, record in self.records.items():
            if record.user_id == user_id:
                self.records[username] = replace(
                    record,
                    failed_attempts=state.failed_attempts,
                    locked_until=state.locked_until,
                )

    def record_security_event(self, event: SecurityEventRecord) -> None:
        self.events.append(event)


def _fast_hasher() -> PasswordHasher:
    return PasswordHasher("argon2id", time_cost=1, memory_cost_kib=8_192, parallelism=1)


def _service(
    repo: FakeRepository,
    clock: FakeClock,
    *,
    max_attempts: int = 5,
    must_change: bool = False,
    changed_at: datetime | None = None,
    password: str = PASSWORD,
) -> AuthService:
    repo.records.setdefault(
        "analista",
        CredentialRecord(
            user_id=1,
            username="analista",
            password_hash=_fast_hasher().hash(password),
            must_change_password=must_change,
            password_changed_at=changed_at or NOW,
        ),
    )
    return AuthService(
        repo,
        hasher=_fast_hasher(),
        password_policy=PasswordPolicy(),
        lockout_policy=LockoutPolicy(max_attempts=max_attempts, lockout_minutes=15),
        clock=clock,
    )


def test_successful_login_audits_event() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    service = _service(repo, clock)

    result = service.authenticate("analista", PASSWORD, source_ip="10.0.0.5")

    assert result.status is AuthStatus.SUCCESS
    assert result.authenticated is True
    assert result.rehashed is False
    assert [event.event_type for event in repo.events] == ["login_success"]
    assert repo.events[0].source_ip == "10.0.0.5"


def test_legacy_hash_is_rehashed_on_login() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    salt = "abc123"
    legacy = legacy_hash(PASSWORD, salt)
    repo.records["legacy"] = CredentialRecord(
        user_id=2,
        username="legacy",
        password_hash=legacy,
        salt=salt,
        password_changed_at=NOW,
    )
    service = AuthService(repo, hasher=_fast_hasher(), clock=clock)

    result = service.authenticate("legacy", PASSWORD)

    assert result.status is AuthStatus.SUCCESS
    assert result.rehashed is True
    stored = repo.records["legacy"]
    assert stored.password_hash.startswith("$argon2id$")
    assert stored.password_hash != legacy
    assert "password_rehashed" in [event.event_type for event in repo.events]


def test_wrong_password_locks_after_five_attempts() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    service = _service(repo, clock)

    remaining = []
    for _ in range(4):
        result = service.authenticate("analista", "incorrecta")
        assert result.status is AuthStatus.INVALID_CREDENTIALS
        remaining.append(result.remaining_attempts)

    assert remaining == [4, 3, 2, 1]

    locked = service.authenticate("analista", "incorrecta")
    assert locked.status is AuthStatus.LOCKED
    assert locked.locked_seconds == 900
    assert repo.records["analista"].locked_until == NOW + timedelta(minutes=15)
    assert repo.events[-1].event_type == "account_locked"


def test_locked_account_rejects_correct_password() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    service = _service(repo, clock, max_attempts=2)
    service.authenticate("analista", "incorrecta")
    service.authenticate("analista", "incorrecta")

    result = service.authenticate("analista", PASSWORD)
    assert result.status is AuthStatus.LOCKED
    assert result.authenticated is False


def test_lockout_expires_and_resets_attempts() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    service = _service(repo, clock, max_attempts=2)

    service.authenticate("analista", "incorrecta")
    service.authenticate("analista", "incorrecta")
    clock.advance(minutes=16)

    result = service.authenticate("analista", PASSWORD)
    assert result.status is AuthStatus.SUCCESS
    assert repo.records["analista"].failed_attempts == 0
    assert repo.records["analista"].locked_until is None

    # Tras expirar, un fallo vuelve a contar desde uno.
    clock.advance(minutes=1)
    failed = service.authenticate("analista", "incorrecta")
    assert failed.remaining_attempts == 1


def test_unknown_user_and_inactive_account() -> None:
    repo = FakeRepository(
        [
            CredentialRecord(
                user_id=3,
                username="inactivo",
                password_hash=_fast_hasher().hash(PASSWORD),
                active=False,
            )
        ]
    )
    service = AuthService(repo, hasher=_fast_hasher(), clock=FakeClock(NOW))

    unknown = service.authenticate("nadie", PASSWORD)
    assert unknown.status is AuthStatus.INVALID_CREDENTIALS
    assert repo.events[-1].event_type == "login_failed"

    inactive = service.authenticate("inactivo", PASSWORD)
    assert inactive.status is AuthStatus.INACTIVE
    assert repo.events[-1].event_type == "login_inactive"


def test_forced_change_and_expired_password_flags() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    service = _service(
        repo,
        clock,
        must_change=True,
        changed_at=NOW - timedelta(days=200),
    )

    result = service.authenticate("analista", PASSWORD)
    assert result.status is AuthStatus.PASSWORD_CHANGE_REQUIRED
    assert result.authenticated is True
    assert result.must_change_password is True
    assert result.password_expired is True


def test_change_password_validates_current_and_policy() -> None:
    repo = FakeRepository()
    clock = FakeClock(NOW)
    service = _service(repo, clock)
    record = repo.records["analista"]
    original_hash = record.password_hash

    wrong = service.change_password(record, "incorrecta", "Nueva-Clave-Segura-2026!")
    assert wrong.status is AuthStatus.INVALID_CREDENTIALS
    assert repo.records["analista"].password_hash == original_hash

    weak = service.change_password(record, PASSWORD, "corta")
    assert weak.status is AuthStatus.WEAK_PASSWORD
    assert weak.assessment is not None and weak.assessment.valid is False

    changed = service.change_password(record, PASSWORD, "Nueva-Clave-Segura-2026!")
    assert changed.status is AuthStatus.SUCCESS
    assert repo.records["analista"].must_change_password is False
    assert repo.records["analista"].password_hash != original_hash
    assert repo.events[-1].event_type == "password_changed"
