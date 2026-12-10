"""Generador de SBOM CycloneDX."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tools.generate_sbom import PackageInfo, build_sbom, main, normalize_name, write_sbom

pytestmark = pytest.mark.unit


def test_normalize_name() -> None:
    assert normalize_name("Foo_Bar.baz") == "foo-bar-baz"


def test_build_sbom_structure() -> None:
    packages = [
        PackageInfo("pydantic", "2.0.0", license="MIT", homepage="https://example.com"),
        PackageInfo("internal_pkg", "1.0.0"),
    ]
    document = build_sbom(packages)
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    components = document["components"]
    assert len(components) == 2
    assert components[0]["purl"] == "pkg:pypi/pydantic@2.0.0"
    assert components[0]["licenses"][0]["license"]["name"] == "MIT"
    assert "licenses" not in components[1]


def test_write_sbom_and_cli(tmp_path: Path) -> None:
    target = tmp_path / "sbom.json"
    write_sbom(target, [PackageInfo("demo", "0.1")])
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["components"][0]["name"] == "demo"

    cli_target = tmp_path / "sbom-cli.json"
    assert main(["--output", str(cli_target), "--quiet"]) == 0
    assert json.loads(cli_target.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
