"""F1-05: clasificación IP por CIDR, etiquetado y listas offline."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest
from forensic_core.intel.ip_classifier import (
    IPClass,
    OfflineIntel,
    classify_ip,
    is_private_ip,
    load_cloud_networks,
    load_tor_exit_nodes,
)
from hypothesis import given, settings
from hypothesis import strategies as st

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("10.1.2.3", IPClass.PRIVATE),
        ("172.16.0.9", IPClass.PRIVATE),
        ("192.168.1.10", IPClass.PRIVATE),
        ("127.0.0.1", IPClass.LOOPBACK),
        ("169.254.10.20", IPClass.LINK_LOCAL),
        ("100.64.0.1", IPClass.CGNAT),
        ("192.0.2.10", IPClass.DOCUMENTATION),
        ("198.18.0.1", IPClass.BENCHMARKING),
        ("224.0.0.1", IPClass.MULTICAST),
        ("240.0.0.1", IPClass.RESERVED),
        ("0.0.0.0", IPClass.UNSPECIFIED),
        ("255.255.255.255", IPClass.BROADCAST),
    ],
)
def test_ipv4_classes(address: str, expected: IPClass) -> None:
    result = classify_ip(address)
    assert expected in result.classes
    assert result.version == 4


def test_public_ip_is_global() -> None:
    result = classify_ip("8.8.8.8")
    assert result.classes == frozenset({IPClass.GLOBAL})
    assert result.is_global is True
    assert result.is_private is False


def test_private_ip_is_preserved_and_labeled() -> None:
    result = classify_ip("192.168.1.10")
    assert result.address == "192.168.1.10"
    assert result.is_private is True
    assert "private" in result.labels
    assert is_private_ip("192.168.1.10") is True
    assert is_private_ip("8.8.8.8") is False


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("::1", IPClass.LOOPBACK),
        ("fe80::1", IPClass.LINK_LOCAL),
        ("fd00::1", IPClass.PRIVATE),
        ("2001:db8::1", IPClass.DOCUMENTATION),
        ("ff02::1", IPClass.MULTICAST),
        ("::", IPClass.UNSPECIFIED),
    ],
)
def test_ipv6_classes(address: str, expected: IPClass) -> None:
    result = classify_ip(address)
    assert expected in result.classes
    assert result.version == 6


def test_tor_and_cloud_overlay() -> None:
    intel = OfflineIntel(
        tor_exit_nodes=frozenset({"185.220.101.45"}),
        cloud_networks={"aws": (ipaddress.ip_network("3.0.0.0/8"),)},
    )
    tor = classify_ip("185.220.101.45", intel=intel)
    assert tor.is_tor is True
    assert IPClass.TOR in tor.classes

    cloud = classify_ip("3.5.4.3", intel=intel)
    assert cloud.is_cloud is True
    assert cloud.cloud_provider == "aws"
    assert IPClass.CLOUD in cloud.classes


def test_invalid_ip_is_rejected() -> None:
    with pytest.raises(ValueError):
        classify_ip("999.999.999.999")
    with pytest.raises(ValueError):
        classify_ip("no-es-ip")


def test_offline_lists_load_from_files(tmp_path: Path) -> None:
    tor_file = tmp_path / "tor.txt"
    tor_file.write_text("# comentario\n185.220.101.45\n\n", encoding="utf-8")
    assert load_tor_exit_nodes(tor_file) == frozenset({"185.220.101.45"})

    cloud_file = tmp_path / "cloud.json"
    cloud_file.write_text(
        json.dumps({"aws": ["3.0.0.0/8"], "gcp": ["35.192.0.0/12"]}),
        encoding="utf-8",
    )
    cloud = load_cloud_networks(cloud_file)
    assert cloud["aws"][0] == ipaddress.ip_network("3.0.0.0/8")

    intel = OfflineIntel.from_files(tor_path=tor_file, cloud_path=cloud_file)
    assert intel.tor_exit_nodes == frozenset({"185.220.101.45"})
    assert classify_ip("35.192.1.1", intel=intel).cloud_provider == "gcp"


def test_invalid_cloud_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_cloud_networks(bad)


@given(st.ip_addresses())
@settings(max_examples=200, deadline=None)
def test_classification_is_total_and_roundtrips(address: object) -> None:
    result = classify_ip(str(address))
    assert result.address == str(ipaddress.ip_address(str(address)))
    assert result.classes
    assert result.is_global is address.is_global  # type: ignore[attr-defined]
    assert result.labels == tuple(sorted(result.labels))


@given(
    st.sampled_from(
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
        ]
    ),
    st.integers(min_value=0, max_value=2**16),
)
@settings(max_examples=100, deadline=None)
def test_private_cidrs_are_always_private(network: str, host: int) -> None:
    net = ipaddress.ip_network(network)
    max_host = net.num_addresses - 1
    address = net.network_address + (host % max_host)
    assert classify_ip(str(address)).is_private is True
