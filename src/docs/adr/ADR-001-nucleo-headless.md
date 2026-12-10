# ADR-001 — Núcleo headless `forensic_core` sin PyQt/FastAPI

- **Estado:** Aceptado (F0-02)
- **Fecha:** 2026-12-09
- **Contexto:** La aplicación 2.0 mezclaba lógica de dominio, persistencia y UI en
  `app/`, lo que impedía reutilizar el motor desde una CLI, una API o pruebas
  headless, y hacía imposible garantizar que la lógica de seguridad no dependiera
  de la interfaz.
- **Decisión:** Todo el dominio, puertos, casos de uso, ingesta, detección,
  almacenamiento, configuración y observabilidad viven en el paquete
  `forensic_core/`. `app/` pasa a ser un **adaptador de escritorio** (PyQt6). El
  núcleo no puede importar `PyQt6`, `fastapi`, `typer` ni `app`.
- **Consecuencias:**
  - La regla es ejecutable: `importlinter.ini` falla si se rompe.
  - La CLI (`forensic-cli`), los tests y los futuros workers consumen el mismo
    núcleo que la UI.
  - Cualquier dependencia de presentación debe inyectarse desde el adaptador.
- **Alternativas descartadas:**
  - Mantener la lógica en `app/` y probar la UI con `pytest-qt`: lento, frágil y
    no permite despliegue headless.
  - Un único paquete con imports condicionales: no impide regresiones.
- **Verificación:**
  ```bash
  lint-imports importlinter.ini --no-logo
  pytest tests/unit/test_import_contract.py
  ```
