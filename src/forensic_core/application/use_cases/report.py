"""Caso de uso de reporte: resumen agregado de un caso (F2-06)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from forensic_core.domain.common import Severity
from forensic_core.storage.repositories.alert_repository import AlertRepository
from forensic_core.storage.repositories.event_repository import EventRepository
from forensic_core.storage.repositories.finding_repository import FindingRepository
from forensic_core.storage.repositories.ioc_repository import IoCRepository

__all__ = ["BuildCaseSummaryUseCase", "CaseSummary"]


@dataclass(frozen=True, slots=True)
class CaseSummary:
    """Conteos agregados de un caso para dashboards y reportes."""

    case_id: int
    events: int = 0
    alerts: int = 0
    iocs: int = 0
    findings: int = 0
    events_by_severity: Mapping[str, int] = field(default_factory=dict)


class BuildCaseSummaryUseCase:
    """Construye un resumen sin cargar las entidades completas."""

    def __init__(
        self,
        events: EventRepository,
        alerts: AlertRepository,
        iocs: IoCRepository,
        findings: FindingRepository,
    ) -> None:
        self._events = events
        self._alerts = alerts
        self._iocs = iocs
        self._findings = findings

    def execute(self, case_id: int) -> CaseSummary:
        by_severity = {
            str(severity): self._events.count(case_id=case_id, severity=severity)
            for severity in Severity
        }
        return CaseSummary(
            case_id=case_id,
            events=self._events.count(case_id=case_id),
            alerts=self._alerts.count(case_id=case_id),
            iocs=self._iocs.count(case_id=case_id),
            findings=self._findings.count(case_id=case_id),
            events_by_severity=by_severity,
        )
