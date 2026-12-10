# ADR-003 — SQLite WAL + FTS5 como almacén principal; DuckDB opcional

- **Estado:** Aceptado (F0-04, base para F6)
- **Fecha:** 2026-12-09
- **Contexto:** La suite debe operar en estaciones de trabajo y entornos
  air-gapped sin servidores externos. El volumen esperado por caso es de miles a
  decenas de millones de eventos.
- **Decisión:** SQLite en modo WAL es el almacén transaccional principal. La
  búsqueda de texto usa FTS5. DuckDB se evalúa como motor analítico **opcional**
  para agregaciones masivas, sin sustituir la fuente de verdad.
- **Consecuencias:**
  - Despliegue simple: un archivo por caso, backup por copia/`VACUUM INTO`.
  - Límite práctico de ~10–50 M eventos por caso; por encima se recomienda
    exportar a DuckDB/Parquet para analítica.
  - WAL exige cuidado con backups en caliente y con sistemas de archivos de red.
  - Las migraciones deben ser compatibles con SQLite (sin features no soportadas).
- **Alternativas descartadas:**
  - PostgreSQL embebido: complejidad operativa y de empaquetado.
  - Solo DuckDB: transacciones y actualizaciones menos maduras para el caso de uso.
- **Verificación:** pruebas de integridad (`PRAGMA integrity_check`), migraciones
  sobre copia y benchmarks de ingesta/búsqueda en fases posteriores.
