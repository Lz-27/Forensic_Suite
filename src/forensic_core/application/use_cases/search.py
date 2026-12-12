"""Caso de uso de búsqueda: consultas paginadas de eventos (F2-06)."""

from __future__ import annotations

from dataclasses import dataclass, field

from forensic_core.domain.common import Severity
from forensic_core.domain.event import Event
from forensic_core.storage.repositories.event_repository import EventRepository

__all__ = ["EventQuery", "EventsPage", "SearchEventsUseCase"]


@dataclass(frozen=True, slots=True)
class EventQuery:
    """Filtros de búsqueda de eventos; ``case_id`` es obligatorio."""

    case_id: int
    batch_id: int | None = None
    severity: Severity | None = None
    limit: int = 100
    offset: int = 0


@dataclass(frozen=True, slots=True)
class EventsPage:
    """Página de resultados junto con el total que cumple el filtro."""

    items: tuple[Event, ...] = field(default_factory=tuple)
    total: int = 0
    limit: int = 0
    offset: int = 0

    @property
    def has_more(self) -> bool:
        return self.offset + len(self.items) < self.total


class SearchEventsUseCase:
    """Ejecuta una :class:`EventQuery` sobre el repositorio de eventos."""

    def __init__(self, repository: EventRepository) -> None:
        self._repository = repository

    def execute(self, query: EventQuery) -> EventsPage:
        items = self._repository.list(
            case_id=query.case_id,
            batch_id=query.batch_id,
            severity=query.severity,
            limit=query.limit,
            offset=query.offset,
        )
        total = self._repository.count(
            case_id=query.case_id,
            batch_id=query.batch_id,
            severity=query.severity,
        )
        return EventsPage(
            items=tuple(items),
            total=total,
            limit=query.limit,
            offset=query.offset,
        )
