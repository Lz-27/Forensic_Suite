"""Puerto de parsing: eventos crudos y contrato de parser (F2-03).

``RawEvent`` usa tipos primitivos para que este módulo no dependa del dominio
ni de la infraestructura. El normalizador (capa de ingesta) lo convierte en
``forensic_core.domain.Event``.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Protocol, runtime_checkable

__all__ = ["ParseContext", "Parser", "RawEvent"]


@dataclass(frozen=True, slots=True)
class RawEvent:
    """Evento sin normalizar emitido por un parser."""

    parser: str
    message: str
    raw: str
    source_type: str = "unknown"
    ts_raw: str | None = None
    host: str | None = None
    user_name: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    action: str | None = None
    outcome: str | None = None
    severity: str | None = None
    fields: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ParseContext:
    """Metadatos de negocio que el parser propaga a cada ``RawEvent``."""

    case_id: int
    batch_id: int
    evidence_id: int | None = None
    path: Path | None = None
    source_type: str = "unknown"


@runtime_checkable
class Parser(Protocol):
    """Contrato de un parser de ingesta."""

    name: str

    def sniff(self, head: bytes, path: Path) -> float:
        """Puntúa (0.0-1.0) la probabilidad de que este parser entienda el archivo."""

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        """Emite eventos crudos en streaming, sin cargar el archivo completo."""
