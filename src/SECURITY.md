# Política de seguridad — Forensic Suite SOC

## Versiones soportadas

| Versión | Soporte |
|---|---|
| 2.0.x (en desarrollo) | Recibe correcciones de seguridad |
| 1.x | Solo correcciones críticas hasta el release 2.0 |

## Reportar una vulnerabilidad

No abras un issue público con detalles explotables. Envía un informe privado al
equipo de seguridad del proyecto con:

- versión y sistema operativo;
- descripción del impacto y pasos de reproducción;
- evidencia adjunta minimizada (sin datos personales);
- propuesta de mitigación, si la tienes.

Acuse de recibo objetivo: 3 días hábiles. Evaluación inicial: 10 días hábiles.
Publicaremos un aviso coordinado tras la corrección.

## Controles de seguridad de la línea base (F0)

- **Núcleo headless:** `import-linter` impide PyQt/FastAPI/Typer en
  `forensic_core`.
- **Migraciones seguras:** checksum, backup obligatorio y `--dry-run`.
- **Logging con redacción:** contraseñas, tokens, JWT, claves privadas y pares
  `clave=valor` se redactan en el handler.
- **Análisis estático:** `ruff`, `mypy` estricto y `bandit`.
- **Dependencias:** `pip-audit` en CI y lockfile de referencia.
- **SBOM:** CycloneDX 1.5 generado con `tools/generate_sbom.py`.
- **Corpus de pruebas:** sintético, determinista y sin datos reales.

## Buenas prácticas para contribuir

- No incluyas credenciales, tokens ni evidencia real en el repositorio.
- Ejecuta antes de enviar cambios:
  ```bash
  ruff check . && ruff format --check .
  mypy
  bandit -r forensic_core app -c pyproject.toml -q
  lint-imports importlinter.ini --no-logo
  pytest
  ```
- Añade pruebas para cualquier cambio en parsers, migraciones o redacción.
- Las migraciones deben ser aditivas y venir con su copia empaquetada.

## Divulgación

Este proyecto se distribuye con fines académicos y profesionales. El uso sobre
evidencia real exige cumplir la normativa local de protección de datos y cadena
de custodia.
