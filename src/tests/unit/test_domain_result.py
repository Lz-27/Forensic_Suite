"""F2-07: ``Result[T]``, errores e idempotencia."""

from __future__ import annotations

import hashlib

import pytest
from forensic_core.domain.errors import (
    ConflictError,
    DomainError,
    IdempotencyError,
    NotFoundError,
    ValidationFailed,
)
from forensic_core.domain.result import Result, evidence_idempotency_key, idempotency_key

pytestmark = pytest.mark.unit


def test_result_ok_and_fail() -> None:
    ok = Result.ok(42)
    failed = Result.fail(NotFoundError("caso no existe"))

    assert ok.success is True
    assert ok.unwrap() == 42
    assert failed.success is False
    assert isinstance(failed.error, NotFoundError)


def test_result_requires_exactly_one_branch() -> None:
    with pytest.raises(ValueError):
        Result(value=None, error=None)
    with pytest.raises(ValueError):
        Result(value=1, error=DomainError("x"))


def test_result_unwrap_raises_domain_error() -> None:
    failed = Result.fail(ConflictError("duplicado"))

    with pytest.raises(ConflictError):
        failed.unwrap()
    assert failed.unwrap_or(7) == 7


def test_result_map_preserves_error() -> None:
    assert Result.ok(2).map(lambda value: value * 3).unwrap() == 6
    assert Result[int].fail(ValidationFailed("x")).map(lambda value: value + 1).success is False


def test_error_codes_are_specific() -> None:
    assert NotFoundError.code == "not_found"
    assert ConflictError.code == "conflict"
    assert IdempotencyError.code == "idempotency_conflict"
    assert issubclass(IdempotencyError, ConflictError)


def test_idempotency_key_is_stable_and_order_sensitive() -> None:
    assert idempotency_key(1, "abc") == idempotency_key(1, "abc")
    assert idempotency_key(1, "abc") != idempotency_key(1, "abd")
    assert idempotency_key(1, "abc") != idempotency_key("abc", 1)


def test_evidence_key_uses_case_and_hash() -> None:
    digest = hashlib.sha256(b"evidence").hexdigest()

    without_batch = evidence_idempotency_key(1, digest)
    with_batch = evidence_idempotency_key(1, digest, batch_id=9)

    assert without_batch != with_batch
    assert evidence_idempotency_key(1, digest.upper()) == without_batch


def test_evidence_key_validates_inputs() -> None:
    with pytest.raises(ValidationFailed, match="SHA-256"):
        evidence_idempotency_key(1, "no-es-un-hash")
    with pytest.raises(ValidationFailed, match="case_id"):
        evidence_idempotency_key(0, hashlib.sha256(b"x").hexdigest())
