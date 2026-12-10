# Changelog

Todos los cambios relevantes se documentan aquí. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el versionado
semántico.

## [Unreleased]

### Añadido — Fase 0 (fundamentos de ingeniería)

- `pyproject.toml` PEP 621 con extras (`desktop`, `ingest`, `intel`, `detection`,
  `network`, `report`, `search`, `security`, `cli`, `api`, `dev`, `build`) y
  entry point `forensic-cli`.
- Paquete headless `forensic_core/` con capas `domain`, `ports`, `application`,
  `ingestion`, `detection`, `intel`, `audit`, `search`, `reporting`, `storage`,
  `security`, `config`, `observability` y `cli`.
- Contrato de arquitectura con `import-linter`: el núcleo no importa PyQt6,
  FastAPI, Typer ni `app`.
- Runner de migraciones con `schema_migrations`, checksum SHA-256, backup,
  `--dry-run` y detección de deriva; baseline `0001_baseline.sql`.
- Configuración tipada con `pydantic-settings` y perfiles `dev`, `prod` y
  `air-gapped`.
- Composition root (`CoreContainer`, `DesktopContainer`) y `EventBus` síncrono
  tipado y thread-safe.
- Logging estructurado JSON/texto, `correlation_id`, rotación y redacción de
  secretos en el handler.
- Empaquetado PyInstaller (`tools/build.py`, `packaging/forensic_suite.spec`)
  con validación previa y modo one-folder.
- Línea base de seguridad: `bandit`, `pip-audit`, SBOM CycloneDX 1.5
  (`tools/generate_sbom.py`) y modelo de amenazas STRIDE.
- Corpus sintético reproducible (`tools/gen_fixtures.py`): auth.log, Apache,
  Syslog, NDJSON, CSV, ZIP, ZIP con traversal, GZIP, PCAP y EVTX.
- CI con matriz Windows/Linux × Python 3.11/3.12, jobs de calidad, seguridad,
  SBOM y smoke de build.
- Documentación: ADR-001 a ADR-004, `SECURITY.md`, `docs/security/THREAT_MODEL.md`
  y `docs/architecture/F0_FOUNDATIONS.md`.

### Cambiado

- `main.py` ejecuta las migraciones versionadas tras inicializar la base legada.
- `app/core/logger.py` delega en `forensic_core.observability.logging`.
- `Pillow` se fija en `>=13` para evitar vulnerabilidades conocidas.

### Seguridad

- Redacción de secretos en logs de aplicación y de terceros.
- `pip-audit` sin vulnerabilidades conocidas en el entorno de referencia.
- `bandit` sin hallazgos en `forensic_core` ni en `app`.
