"""F2-01: entidad ``Case`` y pertenencia."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.case import Case, CaseMember, CaseStatus, Priority
from pydantic import ValidationError

pytestmark = pytest.mark.unit

CREATED = datetime(2026, 1, 1, tzinfo=UTC)


def _case(**overrides: object) -> Case:
    data: dict[str, object] = {
        "case_number": "CASE-2026-001",
        "title": "Intrusión en servidor web",
        "created_at": CREATED,
    }
    data.update(overrides)
    return Case.model_validate(data)


def test_case_defaults() -> None:
    case = _case()

    assert case.status is CaseStatus.NEW
    assert case.priority is Priority.MEDIUM
    assert case.created_at.tzinfo is UTC
    assert case.status.is_open is True
    assert case.closed_at is None


def test_closed_case_is_not_open() -> None:
    case = _case(status=CaseStatus.CLOSED, closed_at=CREATED + timedelta(days=1))

    assert case.status.is_open is False


def test_closed_window_is_validated() -> None:
    with pytest.raises(ValidationError, match="closed_at"):
        _case(closed_at=CREATED - timedelta(seconds=1))


def test_case_numeric_keys_are_positive() -> None:
    with pytest.raises(ValidationError):
        _case(lead_user_id=0)
    with pytest.raises(ValidationError):
        _case(id=0)


def test_case_extra_forbidden() -> None:
    with pytest.raises(ValidationError):
        _case(owner="x")


def test_case_member() -> None:
    member = CaseMember(case_id=1, user_id=2, role="analyst")

    assert member.role == "analyst"
    with pytest.raises(ValidationError):
        CaseMember(case_id=0, user_id=2, role="analyst")
