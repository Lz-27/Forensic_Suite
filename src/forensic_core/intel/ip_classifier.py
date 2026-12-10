"""Clasificación de direcciones IP por CIDR (F1-05).

Regla de producto: las IP privadas **no se descartan** durante la ingesta; se
etiquetan para que el analista decida si las filtra en la consulta.

Las listas de nodos Tor y rangos cloud son offline y opcionales: se cargan de
ficheros locales, nunca de red.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

__all__ = [
    "IPClass",
    "IPClassification",
    "OfflineIntel",
    "classify_ip",
    "is_private_ip",
    "load_cloud_networks",
    "load_tor_exit_nodes",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class IPClass(StrEnum):
    """Etiquetas de clasificación de una IP."""

    GLOBAL = "global"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link-local"
    CGNAT = "cgnat"
    DOCUMENTATION = "documentation"
    BENCHMARKING = "benchmarking"
    MULTICAST = "multicast"
    RESERVED = "reserved"
    UNSPECIFIED = "unspecified"
    BROADCAST = "broadcast"
    TOR = "tor"
    CLOUD = "cloud"


_V4_PRIVATE = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_V4_LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"),)
_V4_LINK_LOCAL = (ipaddress.ip_network("169.254.0.0/16"),)
_V4_CGNAT = (ipaddress.ip_network("100.64.0.0/10"),)
_V4_DOCUMENTATION = tuple(
    ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_V4_BENCHMARKING = (ipaddress.ip_network("198.18.0.0/15"),)
_V4_MULTICAST = (ipaddress.ip_network("224.0.0.0/4"),)
_V4_RESERVED = (ipaddress.ip_network("240.0.0.0/4"),)
_V4_UNSPECIFIED = (ipaddress.ip_network("0.0.0.0/32"),)
_V4_BROADCAST = (ipaddress.ip_network("255.255.255.255/32"),)

_V6_LOOPBACK = (ipaddress.ip_network("::1/128"),)
_V6_UNSPECIFIED = (ipaddress.ip_network("::/128"),)
_V6_PRIVATE = (ipaddress.ip_network("fc00::/7"),)
_V6_LINK_LOCAL = (ipaddress.ip_network("fe80::/10"),)
_V6_DOCUMENTATION = (ipaddress.ip_network("2001:db8::/32"),)
_V6_MULTICAST = (ipaddress.ip_network("ff00::/8"),)


@dataclass(frozen=True, slots=True)
class IPClassification:
    """Resultado inmutable de clasificar una IP."""

    address: str
    version: int
    classes: frozenset[IPClass]
    is_global: bool
    is_private: bool
    is_tor: bool = False
    is_cloud: bool = False
    cloud_provider: str | None = None

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(sorted(item.value for item in self.classes))

    def to_dict(self) -> dict[str, object]:
        return {
            "address": self.address,
            "version": self.version,
            "classes": list(self.labels),
            "is_global": self.is_global,
            "is_private": self.is_private,
            "is_tor": self.is_tor,
            "is_cloud": self.is_cloud,
            "cloud_provider": self.cloud_provider,
        }


@dataclass(frozen=True, slots=True)
class OfflineIntel:
    """Listas locales de nodos Tor y rangos cloud."""

    tor_exit_nodes: frozenset[str] = field(default_factory=frozenset)
    cloud_networks: Mapping[str, tuple[Network, ...]] = field(default_factory=dict)

    def cloud_provider_for(self, address: Address) -> str | None:
        for provider, networks in self.cloud_networks.items():
            if any(
                address.version == network.version and address in network for network in networks
            ):
                return provider
        return None

    @classmethod
    def from_files(
        cls,
        *,
        tor_path: str | Path | None = None,
        cloud_path: str | Path | None = None,
    ) -> OfflineIntel:
        tor = load_tor_exit_nodes(tor_path) if tor_path else frozenset()
        cloud = load_cloud_networks(cloud_path) if cloud_path else {}
        return cls(tor_exit_nodes=tor, cloud_networks=cloud)


EMPTY_INTEL = OfflineIntel()


def classify_ip(value: str, *, intel: OfflineIntel | None = None) -> IPClassification:
    """Clasifica una IPv4/IPv6 sin descartarla nunca."""

    address = ipaddress.ip_address(value)
    classes: set[IPClass] = set()

    if isinstance(address, ipaddress.IPv4Address):
        _classify_v4(address, classes)
    else:
        _classify_v6(address, classes)

    intel = intel or EMPTY_INTEL
    normalized = str(address)
    is_tor = normalized in intel.tor_exit_nodes
    if is_tor:
        classes.add(IPClass.TOR)

    provider = intel.cloud_provider_for(address)
    if provider is not None:
        classes.add(IPClass.CLOUD)

    if not classes:
        classes.add(IPClass.GLOBAL)

    return IPClassification(
        address=normalized,
        version=address.version,
        classes=frozenset(classes),
        is_global=address.is_global,
        is_private=IPClass.PRIVATE in classes,
        is_tor=is_tor,
        is_cloud=provider is not None,
        cloud_provider=provider,
    )


def is_private_ip(value: str) -> bool:
    """Atajo para saber si una IP pertenece a rangos privados/ULA."""

    return classify_ip(value).is_private


def _classify_v4(address: ipaddress.IPv4Address, classes: set[IPClass]) -> None:
    if _in_any(address, _V4_UNSPECIFIED):
        classes.add(IPClass.UNSPECIFIED)
    if _in_any(address, _V4_LOOPBACK):
        classes.add(IPClass.LOOPBACK)
    if _in_any(address, _V4_LINK_LOCAL):
        classes.add(IPClass.LINK_LOCAL)
    if _in_any(address, _V4_PRIVATE):
        classes.add(IPClass.PRIVATE)
    if _in_any(address, _V4_CGNAT):
        classes.add(IPClass.CGNAT)
    if _in_any(address, _V4_DOCUMENTATION):
        classes.add(IPClass.DOCUMENTATION)
    if _in_any(address, _V4_BENCHMARKING):
        classes.add(IPClass.BENCHMARKING)
    if _in_any(address, _V4_MULTICAST):
        classes.add(IPClass.MULTICAST)
    if _in_any(address, _V4_BROADCAST):
        classes.add(IPClass.BROADCAST)
    if _in_any(address, _V4_RESERVED):
        classes.add(IPClass.RESERVED)


def _classify_v6(address: ipaddress.IPv6Address, classes: set[IPClass]) -> None:
    if _in_any(address, _V6_UNSPECIFIED):
        classes.add(IPClass.UNSPECIFIED)
    if _in_any(address, _V6_LOOPBACK):
        classes.add(IPClass.LOOPBACK)
    if _in_any(address, _V6_LINK_LOCAL):
        classes.add(IPClass.LINK_LOCAL)
    if _in_any(address, _V6_PRIVATE):
        classes.add(IPClass.PRIVATE)
    if _in_any(address, _V6_DOCUMENTATION):
        classes.add(IPClass.DOCUMENTATION)
    if _in_any(address, _V6_MULTICAST):
        classes.add(IPClass.MULTICAST)


def _in_any(address: Address, networks: tuple[Network, ...]) -> bool:
    return any(address.version == network.version and address in network for network in networks)


def load_tor_exit_nodes(path: str | Path) -> frozenset[str]:
    """Carga una lista de IPs Tor (una por línea, admite ``#``)."""

    nodes: set[str] = set()
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        nodes.add(str(ipaddress.ip_address(line)))
    return frozenset(nodes)


def load_cloud_networks(path: str | Path) -> Mapping[str, tuple[Network, ...]]:
    """Carga ``{"aws": ["3.0.0.0/8", ...], ...}`` desde JSON local."""

    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("El fichero cloud debe contener un objeto JSON provider -> CIDRs.")
    result: dict[str, tuple[Network, ...]] = {}
    for provider, networks in payload.items():
        if not isinstance(provider, str) or not isinstance(networks, Iterable):
            raise ValueError("Formato cloud inválido.")
        result[provider] = tuple(ipaddress.ip_network(str(net)) for net in networks)
    return result
