"""Generador de SBOM CycloneDX 1.5 sin dependencias externas (F0-09).

Uso::

    python tools/generate_sbom.py --output sbom.json

El SBOM incluye todas las distribuciones instaladas en el entorno activo. En
CI se ejecuta tras instalar el proyecto para adjuntar el artefacto al release.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_core import __version__

_SPEC_VERSION = "1.5"
_NAME_RE = re.compile(r"[-_.]+")


@dataclass(frozen=True, slots=True)
class PackageInfo:
    name: str
    version: str
    license: str | None = None
    homepage: str | None = None


def normalize_name(name: str) -> str:
    return _NAME_RE.sub("-", name).lower()


def _license_of(dist: metadata.Distribution) -> str | None:
    value = dist.metadata.get("License")
    if value and value.strip() and value.strip().upper() != "UNKNOWN":
        return value.strip()
    classifiers = dist.metadata.get_all("Classifier") or []
    for classifier in classifiers:
        if classifier.startswith("License ::"):
            return classifier.split("::")[-1].strip()
    return None


def _homepage_of(dist: metadata.Distribution) -> str | None:
    for key in ("Home-page", "Homepage"):
        value = dist.metadata.get(key)
        if value:
            return str(value)
    for item in dist.metadata.get_all("Project-URL") or []:
        if "," in item:
            label, url = item.split(",", 1)
            if "home" in label.lower() or "source" in label.lower():
                return url.strip()
    return None


def collect_packages() -> list[PackageInfo]:
    packages: list[PackageInfo] = []
    seen: set[tuple[str, str]] = set()
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        version = dist.version
        if not name or not version:
            continue
        key = (normalize_name(name), version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            PackageInfo(
                name=normalize_name(name),
                version=version,
                license=_license_of(dist),
                homepage=_homepage_of(dist),
            )
        )
    return sorted(packages, key=lambda pkg: (pkg.name, pkg.version))


def build_sbom(packages: Iterable[PackageInfo] | None = None) -> dict[str, object]:
    """Construye un documento CycloneDX 1.5 serializable."""

    items = list(packages) if packages is not None else collect_packages()
    components: list[dict[str, object]] = []
    for pkg in items:
        component: dict[str, object] = {
            "type": "library",
            "name": pkg.name,
            "version": pkg.version,
            "purl": f"pkg:pypi/{pkg.name}@{pkg.version}",
        }
        if pkg.license:
            component["licenses"] = [{"license": {"name": pkg.license}}]
        if pkg.homepage:
            component["externalReferences"] = [{"type": "website", "url": pkg.homepage}]
        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": _SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(tz=UTC).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "forensic-suite-soc",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "forensic-suite-soc",
                "version": __version__,
            },
        },
        "components": components,
    }


def write_sbom(output: str | Path, packages: Iterable[PackageInfo] | None = None) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    document = build_sbom(packages)
    path.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "-o", default="sbom.json")
    parser.add_argument("--quiet", "-q", action="store_true")
    args = parser.parse_args(argv)

    path = write_sbom(args.output)
    if not args.quiet:
        document = json.loads(path.read_text(encoding="utf-8"))
        print(f"SBOM CycloneDX {document['specVersion']} generado: {path}")
        print(f"Componentes: {len(document['components'])}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
