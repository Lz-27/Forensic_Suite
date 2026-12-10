# ADR-004 — Migraciones versionadas y aditivas con runner propio

- **Estado:** Aceptado (F0-04)
- **Fecha:** 2026-12-09
- **Contexto:** La versión 1.0 ya tiene bases SQLite desplegadas. Una actualización
  debe conservar la evidencia y los usuarios, y debe poder abortar de forma segura.
- **Decisión:** Migraciones SQL numeradas (`0001_baseline.sql`, …) aplicadas por
  un runner propio que:
  1. registra cada versión en `schema_migrations` con checksum SHA-256;
  2. detecta deriva de checksum y aborta;
  3. crea un backup obligatorio antes de aplicar cambios;
  4. soporta `--dry-run` para inspeccionar el plan sin tocar la base;
  5. ejecuta cada migración en una transacción.
- **Consecuencias:**
  - Las migraciones son **aditivas**: no se permite `DROP` destructivo sin una
    migración de datos explícita y revisada.
  - El baseline refleja el esquema legado y no siembra credenciales en producción.
  - La copia empaquetada en `forensic_core/storage/migrations/sql/` debe ser
    byte-idéntica a `migrations/` (test que lo garantiza).
- **Alternativas descartadas:**
  - Alembic: añade SQLAlchemy y complejidad para un esquema pequeño.
  - `executescript` sin transacción: no permite rollback fiable.
- **Verificación:**
  ```bash
  forensic-cli db status
  forensic-cli db migrate --dry-run
  forensic-cli db migrate --backup
  pytest tests/integration/test_migrations.py
  ```
