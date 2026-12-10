# Modelo de amenazas STRIDE — Forensic Suite SOC

- **Versión:** 0.1 (línea base F0-09)
- **Fecha:** 2026-12-09
- **Alcance:** estación de trabajo forense, núcleo `forensic_core`, CLI,
  almacenamiento SQLite y build distribuible. No cubre todavía la API ni los
  plugins de terceros, que se incorporan en fases posteriores.

## 1. Activos

| Activo | Descripción | Impacto si se compromete |
|---|---|---|
| Evidencia original | Logs, EVTX, PCAP, ZIP y artefactos recolectados | Pérdida de valor probatorio |
| Cadena de custodia | Hashes, manifiestos, auditoría de sesiones | Impugnación legal del peritaje |
| Credenciales | Usuarios, hashes de contraseña, futuros secretos TOTP | Acceso no autorizado |
| Base de datos del caso | `data/forensic_suite.db` y backups | Divulgación o alteración masiva |
| Configuración | `.env`, perfiles, rutas de evidencia | Desvío de datos o denegación de servicio |
| Reportes | Exportaciones CSV/PDF firmadas | Repudio o manipulación de conclusiones |
| Cadena de suministro | Dependencias, lockfile, binarios | Ejecución de código malicioso |

## 2. Actores y superficies de confianza

| Actor | Confianza | Superficie |
|---|---|---|
| Analista local | Alta, pero puede equivocarse | UI PyQt, CLI, ficheros de evidencia |
| Administrador | Alta | Configuración, migraciones, backups |
| Evidencia no confiable | Ninguna | Parsers de logs, EVTX, ZIP, PCAP |
| Dependencias de terceros | Media | Instalación y build |
| Atacante con acceso al host | Baja | Base de datos, logs, ficheros temporales |

**Fronteras de confianza:** (1) ficheros de evidencia → parser; (2) UI/CLI →
núcleo; (3) núcleo → SQLite; (4) proyecto → dependencias; (5) build → binario
distribuido.

## 3. Análisis STRIDE

| Amenaza | Escenario | Control actual (F0) | Trabajo futuro |
|---|---|---|---|
| **S**poofing | Suplantación de usuario o de un feed CTI | Contraseñas con hash + salt; sesión local | F1: Argon2id/bcrypt, MFA/TOTP, lockout |
| **T**ampering | Alteración de evidencia, BD o auditoría | Baseline aditivo, hashes SHA-256 de evidencia, migraciones con checksum | F2/F7: hash chain append-only, firma de reportes |
| **R**epudiation | Negar una acción o una exportación | `auditoria_sesiones`, logging estructurado con `correlation_id` | F2: auditoría inmutable firmada |
| **I**nformation disclosure | Secretos en logs, evidencia en claro | Redacción de secretos en handlers; `.env` fuera de git; perfil air-gapped | F1/F2: cifrado AES-256-GCM, keyring/DPAPI |
| **D**enial of service | ZIP bomba, fichero gigante, parser malicioso | Corpus con ZIP traversal; límites en generador y lector previstos | F1/F3: límites de tamaño/profundidad, timeouts |
| **E**levation of privilege | Saltarse el RBAC desde la UI | RBAC en memoria en la app legada | F1: autorización en capa de aplicación con tests |

## 4. Amenazas específicas de F0

1. **Import de PyQt en el núcleo** → regla `import-linter` + test AST.
2. **Deriva de migraciones** → checksum en `schema_migrations`; `db migrate`
   aborta si el checksum no coincide.
3. **Backup inconsistente** → backup previo obligatorio y `PRAGMA integrity_check`.
4. **Fuga de secretos en logs** → `RedactionFilter` en consola y fichero; pruebas
   con tokens, JWT, claves privadas y pares `password=`.
5. **Dependencia vulnerable** → `pip-audit` en CI, lockfile de referencia y SBOM
   CycloneDX por release.
6. **Build no reproducible** → spec PyInstaller versionado, `tools/build.py
   --check` y smoke de build en CI.
7. **Corpus no determinista** → generador con semilla fija y pruebas de igualdad
   de hashes.

## 5. Supuestos

- El host del analista está razonablemente endurecido y libre de malware.
- La evidencia se recibe por un canal controlado y se hashea antes de analizar.
- Los secretos de producción se inyectan por variables de entorno o gestor de
  secretos, nunca en el repositorio.
- El despliegue air-gapped no tiene salida a Internet; cualquier enriquecimiento
  CTI usa caché local.

## 6. Riesgos residuales aceptados en F0

| Riesgo | Nivel | Mitigación / decisión |
|---|---|---|
| Sin cifrado de evidencia en reposo | Alto | Se aborda en F1/F2 (ADR-07) |
| Sin RBAC en la capa de aplicación | Alto | Se aborda en F1-04 (ADR-10) |
| Sin MFA | Medio | Se aborda en F1-03 |
| Sin firma de reportes | Medio | Se aborda en F2/F8 (ADR-12) |
| Credenciales seed en desarrollo | Medio | El baseline no las siembra; F1 elimina el seed en producción (ADR-11) |

## 7. Revisión

Este documento se actualiza al cierre de cada fase. La revisión final (F10-02)
debe verificar que cada amenaza tiene control implementado o riesgo aceptado por
escrito.
