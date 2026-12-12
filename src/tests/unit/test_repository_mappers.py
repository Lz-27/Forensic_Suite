"""F2-04: roundtrip de mappers fila <-> entidad."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from forensic_core.domain.alert import Alert, AlertStatus
from forensic_core.domain.case import Case, CaseStatus, Priority
from forensic_core.domain.common import Outcome, Severity, SourceType
from forensic_core.domain.event import Event
from forensic_core.domain.finding import Finding, FindingStatus
from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.storage.repositories.mappers import (
    ALERT_INSERT_COLUMNS,
    CASE_INSERT_COLUMNS,
    EVENT_INSERT_COLUMNS,
    FINDING_INSERT_COLUMNS,
    IOC_INSERT_COLUMNS,
    alert_to_params,
    case_to_params,
    event_to_params,
    finding_to_params,
    ioc_to_params,
    row_to_alert,
    row_to_case,
    row_to_event,
    row_to_finding,
    row_to_ioc,
)

pytestmark = pytest.mark.unit

TS = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def _row(columns: tuple[str, ...], params: tuple[Any, ...], entity_id: int) -> dict[str, Any]:
    return {"id": entity_id, **dict(zip(columns, params, strict=True))}


def _event() -> Event:
    return Event(
        case_id=1,
        batch_id=2,
        evidence_id=3,
        ts_utc=TS,
        ts_raw="2026-01-01T12:00:00Z",
        ingested_at=TS + timedelta(seconds=1),
        source_type=SourceType.SYSLOG,
        parser="syslog",
        host="host",
        user_name="root",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.1",
        src_port=4444,
        dst_port=22,
        protocol="tcp",
        action="accepted",
        outcome=Outcome.SUCCESS,
        severity=Severity.HIGH,
        message="Accepted password",
        raw="<13>Jan 1 host sshd: Accepted password",
        fields={"pid": 1},
        rule_ids=["rule-1"],
        technique_ids=["T1110"],
    )


def test_event_roundtrip() -> None:
    event = _event()
    row = _row(EVENT_INSERT_COLUMNS, event_to_params(event), entity_id=9)

    restored = row_to_event(row)

    assert restored.id == 9
    assert restored.model_dump(exclude={"id"}) == event.model_dump(exclude={"id"})
    assert restored.fields == {"pid": 1}
    assert str(restored.src_ip) == "10.0.0.5"


def test_event_mapper_tolerates_broken_json() -> None:
    row = _row(EVENT_INSERT_COLUMNS, event_to_params(_event()), entity_id=9)
    row["fields_json"] = "{not json"
    row["rule_ids"] = ""
    row["technique_ids"] = "null"

    restored = row_to_event(row)

    assert restored.fields == {}
    assert restored.rule_ids == []
    assert restored.technique_ids == []


def test_case_roundtrip() -> None:
    case = Case(
        case_number="CASE-2026-001",
        title="Intrusión",
        client="ACME",
        lead_user_id=4,
        status=CaseStatus.IN_PROGRESS,
        priority=Priority.HIGH,
        classification="confidential",
        description="demo",
        created_at=TS,
        closed_at=TS + timedelta(days=1),
    )
    row = _row(CASE_INSERT_COLUMNS, case_to_params(case), entity_id=3)

    restored = row_to_case(row)

    assert restored.id == 3
    assert restored.model_dump(exclude={"id"}) == case.model_dump(exclude={"id"})


def test_alert_roundtrip() -> None:
    alert = Alert(
        case_id=1,
        rule_id="builtin-ssh",
        event_id=10,
        ts_utc=TS,
        severity=Severity.CRITICAL,
        status=AlertStatus.TRIAGED,
        assignee_id=2,
        title="Fuerza bruta",
        description="muchos fallos",
        technique_ids=["T1110"],
        risk_score=80,
        confidence=0.95,
        dedup_key="ssh:10.0.0.5",
        created_at=TS,
        updated_at=TS + timedelta(minutes=5),
    )
    row = _row(ALERT_INSERT_COLUMNS, alert_to_params(alert), entity_id=5)

    restored = row_to_alert(row)

    assert restored.id == 5
    assert restored.model_dump(exclude={"id"}) == alert.model_dump(exclude={"id"})


def test_finding_roundtrip() -> None:
    finding = Finding(
        case_id=1,
        category="authentication",
        title="Sin MFA",
        severity=Severity.MEDIUM,
        control_ref="ISO27001-A.9",
        evidence_ref="evidence-1",
        description="detalle",
        remediation="activar MFA",
        status=FindingStatus.OPEN,
        created_at=TS,
    )
    row = _row(FINDING_INSERT_COLUMNS, finding_to_params(finding), entity_id=7)

    restored = row_to_finding(row)

    assert restored.id == 7
    assert restored.model_dump(exclude={"id"}) == finding.model_dump(exclude={"id"})


def test_ioc_roundtrip() -> None:
    ioc = IoC(
        case_id=1,
        type=IoCType.IPV4,
        value="10.0.0.5",
        value_norm="10.0.0.5",
        first_seen=TS,
        last_seen=TS + timedelta(minutes=10),
        count=3,
        risk_score=50,
        confidence=0.7,
        classification="scanner",
        sources=["cti", "manual"],
    )
    row = _row(IOC_INSERT_COLUMNS, ioc_to_params(ioc), entity_id=11)

    restored = row_to_ioc(row)

    assert restored.id == 11
    assert restored.model_dump(exclude={"id"}) == ioc.model_dump(exclude={"id"})
    assert restored.sources == ["cti", "manual"]


def test_column_lists_drive_insert_order() -> None:
    assert len(EVENT_INSERT_COLUMNS) == len(event_to_params(_event()))
    assert len(CASE_INSERT_COLUMNS) == len(case_to_params(Case(case_number="c", title="t")))
