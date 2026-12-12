-- ============================================================================
-- 0005_legacy_views.sql — Vistas de compatibilidad para la UI legada (F2-05)
-- ============================================================================
-- La migración es aditiva: no renombra ni elimina tablas v1. Estas vistas
-- exponen el esquema núcleo v2 con los nombres/columnas que la UI actual ya
-- consulta, de modo que una transición gradual no obliga a reescribir la UI
-- antes de que el pipeline v2 esté completo.
--
-- Solo lectura: no se crean triggers ni se permite escritura.
-- ============================================================================

CREATE VIEW IF NOT EXISTS v_legacy_lotes_analisis AS
SELECT
    b.id                AS id,
    b.user_id           AS usuario_id,
    b.source_path       AS ruta_carpeta,
    b.started_at        AS fecha_analisis,
    (SELECT COUNT(*) FROM evidence e WHERE e.batch_id = b.id) AS total_archivos,
    (
        SELECT COUNT(DISTINCT o.ioc_id)
        FROM ioc_occurrences o
        JOIN events ev ON ev.id = o.event_id
        WHERE ev.batch_id = b.id
    ) AS total_iocs,
    (
        SELECT COUNT(*)
        FROM alerts a
        JOIN events ev ON ev.id = a.event_id
        WHERE ev.batch_id = b.id
    ) AS total_alertas,
    b.status            AS estado
FROM batches b;

CREATE VIEW IF NOT EXISTS v_legacy_archivos_inventario AS
SELECT
    e.id                AS id,
    e.batch_id          AS lote_id,
    e.filename          AS nombre_archivo,
    e.original_path     AS ruta_relativa,
    COALESCE(e.extension, '') AS extension,
    e.size_bytes        AS tamano_bytes,
    e.mtime             AS fecha_modificacion,
    e.sha256            AS hash_sha256
FROM evidence e;

CREATE VIEW IF NOT EXISTS v_legacy_eventos_alertas AS
SELECT
    a.id                AS id,
    ev.batch_id         AS lote_id,
    ev.evidence_id      AS archivo_id,
    a.severity          AS nivel_severidad,
    a.rule_id           AS regla_id,
    a.title             AS regla_nombre,
    COALESCE(ev.raw, '') AS linea_contenido,
    0                   AS linea_numero,
    COALESCE(a.ts_utc, a.created_at) AS timestamp_evento
FROM alerts a
LEFT JOIN events ev ON ev.id = a.event_id;

CREATE VIEW IF NOT EXISTS v_legacy_indicadores_ioc AS
SELECT
    i.id                AS id,
    ev.batch_id         AS lote_id,
    ev.evidence_id      AS archivo_id,
    i.type              AS tipo,
    i.value             AS valor,
    i.count             AS frecuencia,
    COALESCE(o.line_no, 0) AS linea_numero
FROM iocs i
LEFT JOIN ioc_occurrences o ON o.ioc_id = i.id
LEFT JOIN events ev ON ev.id = o.event_id;
