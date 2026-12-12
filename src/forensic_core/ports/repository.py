"""Puerto genérico de repositorio (F2-03).

El protocolo es genérico para no acoplar ``ports`` al paquete de dominio. La
especialización (``Repository[Event]``) se declara en la capa de aplicación o
de persistencia.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol, TypeVar, runtime_checkable

__all__ = ["Repository"]

T = TypeVar("T")


@runtime_checkable
class Repository(Protocol[T]):
    """Contrato CRUD mínimo sobre una entidad."""

    def get(self, entity_id: int) -> T | None: ...

    def list(self, **filters: object) -> list[T]: ...

    def add(self, entity: T) -> T: ...

    def add_many(self, entities: Iterable[T]) -> int: ...

    def delete(self, entity_id: int) -> bool: ...
