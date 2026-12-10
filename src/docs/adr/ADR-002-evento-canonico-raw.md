# ADR-002 — Evento canónico con `raw` preservado

- **Estado:** Aceptado (base para F1/F3)
- **Fecha:** 2026-12-09
- **Contexto:** La ingesta normaliza logs de distintas fuentes (auth.log,
  Apache, Syslog, EVTX, JSON, CSV, PCAP). Normalizar es necesario para detectar y
  correlacionar, pero una transformación destructiva rompe el valor probatorio
  del artefacto original.
- **Decisión:** El modelo canónico de evento conserva siempre el payload original
  en un campo `raw` (texto o bytes serializados de forma segura) junto a los
  campos normalizados. Los detectores y la búsqueda consumen los campos
  normalizados; la exportación y la auditoría pueden recuperar `raw`.
- **Consecuencias:**
  - Mayor almacenamiento; se mitiga con compresión, retención configurable y
    almacenamiento del `raw` solo cuando aporta valor probatorio.
  - Los esquemas de evento son versionados y aditivos.
  - La redacción de secretos se aplica a logs, no al `raw` de evidencia (que se
    protege con cifrado y control de acceso en fases posteriores).
- **Alternativas descartadas:**
  - Guardar solo campos normalizados: pérdida de evidencia y de capacidad de
    reproceso.
  - Guardar solo el original: detección y correlación inviables.
- **Verificación:** pruebas de ingesta comparan `raw` con el fixture de origen y
  comprueban que los campos normalizados son deterministas.
