"""Normalizador de eventos: ``RawEvent`` -> ``Event`` canónico (F2-02).

Reglas:

* Las marcas de tiempo se interpretan como UTC cuando no traen zona; si no se
  pueden parsear, ``ts_utc`` queda en ``None`` y se conserva ``ts_raw``.
* Los valores inválidos (IP, puerto, enum) no se descartan silenciosamente: se
  anulan en el campo canónico y su valor original se conserva en ``fields``
  con una clave ``invalid_*`` para auditoría.
* Los campos desconocidos del parser se copian tal cual a ``fields``.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from forensic_core.domain.common import Outcome, Severity, SourceType
from forensic_core.domain.errors import ValidationFailed
from forensic_core.domain.event import Event
from forensic_core.domain.result import Result
from forensic_core.ports.clock import Clock, SystemClock
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = [
    "EventNormalizer",
    "parse_timestamp",
]

_ISO_FORMATS: tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
    "%b %d %Y %H:%M:%S",
)


def parse_timestamp(value: str | None) -> datetime | None:
    """Parsea una marca temporal a UTC; devuelve ``None`` si no es posible."""

    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    parsed: datetime | None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
        for fmt in _ISO_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


class EventNormalizer:
    """Convierte eventos crudos en entidades de dominio validadas."""

    def __init__(
        self,
        *,
        clock: Clock | None = None,
        default_severity: Severity = Severity.LOW,
    ) -> None:
        self._clock = clock or SystemClock()
        self._default_severity = default_severity

    def normalize(self, raw: RawEvent, ctx: ParseContext) -> Result[Event]:
        """Normaliza un evento; devuelve ``Result.fail`` solo ante datos base inválidos."""

        fields: dict[str, Any] = dict(raw.fields)
        source_type = self._enum(
            SourceType, raw.source_type, SourceType.UNKNOWN, fields, "source_type"
        )
        outcome = self._enum(Outcome, raw.outcome, Outcome.UNKNOWN, fields, "outcome")
        severity = self._enum(Severity, raw.severity, self._default_severity, fields, "severity")
        ts_utc = parse_timestamp(raw.ts_raw)
        if raw.ts_raw and ts_utc is None:
            fields.setdefault("invalid_ts_raw", raw.ts_raw)

        try:
            event = Event(
                case_id=ctx.case_id,
                batch_id=ctx.batch_id,
                evidence_id=ctx.evidence_id,
                ts_utc=ts_utc,
                ts_raw=raw.ts_raw,
                ingested_at=self._clock.now(),
                source_type=source_type,
                parser=raw.parser,
                host=raw.host,
                user_name=raw.user_name,
                src_ip=self._ip(raw.src_ip, fields, "src_ip"),
                dst_ip=self._ip(raw.dst_ip, fields, "dst_ip"),
                src_port=self._port(raw.src_port, fields, "src_port"),
                dst_port=self._port(raw.dst_port, fields, "dst_port"),
                protocol=raw.protocol,
                action=raw.action,
                outcome=outcome,
                severity=severity,
                message=raw.message,
                raw=raw.raw,
                fields=fields,
            )
        except ValueError as exc:  # pydantic.ValidationError deriva de ValueError
            return Result.fail(ValidationFailed(f"Evento inválido: {exc}"))
        return Result.ok(event)

    # -- saneamiento ----------------------------------------------------
    @staticmethod
    def _enum(
        enum_type: type[SourceType] | type[Outcome] | type[Severity],
        value: str | None,
        default: Any,
        fields: dict[str, Any],
        name: str,
    ) -> Any:
        if value is None or value == "":
            return default
        try:
            return enum_type(value)
        except ValueError:
            fields.setdefault(f"invalid_{name}", value)
            return default

    @staticmethod
    def _ip(
        value: str | None,
        fields: dict[str, Any],
        name: str,
    ) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        if not value:
            return None
        try:
            return ipaddress.ip_address(value.strip())
        except ValueError:
            fields.setdefault(f"invalid_{name}", value)
            return None

    @staticmethod
    def _port(value: int | None, fields: dict[str, Any], name: str) -> int | None:
        if value is None:
            return None
        if not 0 <= value <= 65535:
            fields.setdefault(f"invalid_{name}", value)
            return None
        return value
