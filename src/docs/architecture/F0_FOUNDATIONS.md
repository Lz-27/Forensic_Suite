# Fase 0 — Fundamentos de ingeniería

Este documento resume cómo quedó el andamiaje de la Fase 0 y cómo verificar cada
criterio de aceptación.

## 1. Estructura

```text
forensic_suite/
├── forensic_core/              # Núcleo headless (sin PyQt)
│   ├── domain/                 # Entidades, value objects, errores
│   ├── ports/                  # Protocolos (Clock, repositorios, proveedores)
│   ├── application/            # Casos de uso
│   ├── ingestion/              # Lectores y normalizadores
│   ├── detection/              # Motores stateless/stateful
│   ├── intel/                  # Threat intelligence
│   ├── audit/                  # Auditoría y cadena de custodia
│   ├── search/                 # Búsqueda (FTS5 / consultas)
│   ├── reporting/              # Exportación y reportes
│   ├── storage/                # SQLite, migraciones, backups
│   ├── security/               # Controles de seguridad
│   ├── config/                 # Settings tipados y perfiles
│   ├── observability/          # Logging, redacción, EventBus
│   └── cli/                    # forensic-cli (Typer)
├── app/                        # Adaptador de escritorio PyQt6
├── migrations/                 # Migraciones canónicas
├── forensic_core/storage/migrations/sql/  # Copia empaquetada (byte-idéntica)
├── tests/                      # unit, integration, e2e, ui, perf, build
├── tests/fixtures/corpus/      # Corpus sintético determinista
├── tools/                      # build.py, gen_fixtures.py, generate_sbom.py
├── packaging/                  # Spec de PyInstaller
├── docs/                       # ADR, arquitectura, seguridad
└── .github/workflows/ci.yml    # CI
```

## 2. Reglas de capas

`importlinter.ini` define tres contratos:

1. **Núcleo headless:** `forensic_core` no importa `PyQt6`, `fastapi`, `typer`,
   `app`, `matplotlib` ni `seaborn`.
2. **Independencia:** `domain` y `ports` no dependen de otras capas.
3. **Dirección de dependencias:**
   ```text
   cli
   application
   storage | observability
   config
   domain | ports
   ```

`config` es una capa inferior porque `observability` y `storage` la consumen.
`composition_root` queda fuera del contrato de capas: es el único punto que
compone todo.

## 3. Configuración y perfiles

- `forensic_core/config/settings.py` define `Settings` con submodelos tipados
  (`DatabaseSettings`, `ObservabilitySettings`, `SecuritySettings`, `PathSettings`).
- Perfiles empaquetados en `config/profiles/`: `dev.env`, `prod.env`,
  `air-gapped.env`.
- Orden de precedencia: variables de entorno > `.env` del proyecto > perfil.
- `FORENSIC_PROFILE` selecciona el perfil; por defecto `dev`.

Ejemplo:

```bash
set FORENSIC_PROFILE=prod
forensic-cli config show
```

## 4. Observabilidad

- `configure_logging()` es idempotente; `force=True` reinstala handlers.
- `dev` usa texto; `prod` y `air-gapped` usan JSON de una línea.
- Cada evento incluye `correlation_id` (contextvar) y metadatos de módulo/línea.
- `RedactionFilter` redacta en consola y fichero: contraseñas, tokens, JWT,
  claves privadas, `Bearer`/`Basic`, claves AWS y `sk-…`.
- `app/core/logger.py` mantiene la API legada y delega en el núcleo.

## 5. Migraciones

- Canónicas en `migrations/`; copia empaquetada en
  `forensic_core/storage/migrations/sql/`.
- `schema_migrations` guarda `version`, `checksum`, `applied_at`.
- `migrate` crea backup (`.bak`) y ejecuta cada script en transacción.
- `--dry-run` imprime el plan; `--json` devuelve máquina-legible.
- Si el checksum de una migración aplicada cambia, aborta con error.

```bash
forensic-cli db status
forensic-cli db migrate --dry-run
forensic-cli db migrate --backup
forensic-cli db migrate --json
```

## 6. Composition root y EventBus

- `forensic_core.composition_root.CoreContainer` construye settings, logger,
  base de datos, bus y reloj.
- `app.composition_root.DesktopContainer` envuelve el contenedor del núcleo y
  añade servicios de escritorio.
- `EventBus` es síncrono, tipado y thread-safe; los suscriptores se registran por
  tipo de evento y se ejecutan en orden de registro.

## 7. Empaquetado y build

```bash
python tools/build.py --check     # valida Python, PyInstaller, spec y entry point
python tools/build.py --dry-run   # imprime el comando
python tools/build.py             # compila en dist/ForensicSuiteSOC
python tools/build.py --clean     # limpia build/ y dist/
```

El spec es one-folder, `console=False`, y excluye herramientas de desarrollo.
El smoke de CI compila en Linux y publica el artefacto.

## 8. Seguridad y SBOM

```bash
bandit -r forensic_core app -c pyproject.toml -q
pip-audit --progress-spinner off
python tools/generate_sbom.py -o sbom.json
```

- `bandit` sin hallazgos en el código de F0.
- `pip-audit` sin vulnerabilidades conocidas en el entorno de referencia.
- SBOM CycloneDX 1.5 con todos los componentes instalados.
- Modelo de amenazas en `docs/security/THREAT_MODEL.md`.

## 9. Corpus sintético

`tools/gen_fixtures.py` genera, con semilla fija:

| Artefacto | Ruta |
|---|---|
| auth.log | `corpus/auth.log` |
| Apache | `corpus/apache_access.log` |
| Syslog RFC5424 | `corpus/syslog_rfc5424.log` |
| NDJSON | `corpus/events.ndjson` |
| CSV | `corpus/events.csv` |
| Notas de texto | `corpus/notes.txt` |
| ZIP | `corpus/bundle.zip` |
| ZIP traversal | `corpus/bundle_traversal.zip` |
| GZIP | `corpus/auth.log.gz` |
| PCAP | `corpus/capture.pcap` |
| EVTX | `corpus/evtx/security_short.evtx` |
| Manifiesto SHA-256 | `corpus/MANIFEST.sha256` |

```bash
python tools/gen_fixtures.py --out-dir tests/fixtures/corpus
pytest tests/integration/test_fixtures.py
```

## 10. Puertas de calidad

```bash
ruff check .
ruff format --check .
mypy
bandit -r forensic_core app -c pyproject.toml -q
lint-imports importlinter.ini --no-logo
pytest
```

Cobertura mínima del núcleo: **60 %** (`coverage.fail_under`). En el entorno de
referencia la suite supera el 90 %.

## 11. Mapeo de aceptación F0

| Criterio | Evidencia |
|---|---|
| `pytest` en Windows/Linux, cobertura ≥60 % | `.github/workflows/ci.yml` job `tests`; `pyproject.toml` |
| `ruff`, `mypy`, `bandit` sin hallazgos altos | job `quality`; ejecución local |
| `import-linter` bloquea PyQt en el núcleo | contrato `core-is-headless` + test AST |
| `forensic-cli db migrate --dry-run` sobre copia | tests de integración y comando CLI |
| Build PyInstaller inicia login | job `build-smoke`; `tools/build.py` |
