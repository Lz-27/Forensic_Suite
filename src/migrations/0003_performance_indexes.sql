-- ============================================================================
-- 0003_performance_indexes.sql — Índices para paginación y consultas (F1-09)
-- ============================================================================
-- Aditiva e idempotente. Acelera las consultas paginadas de la UI/CLI sin
-- cambiar el modelo de datos ni el comportamiento de la ingesta.
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_auditoria_usuario_fecha
    ON auditoria_sesiones(usuario_id, inicio_sesion DESC);

CREATE INDEX IF NOT EXISTS idx_lotes_usuario_fecha
    ON lotes_analisis(usuario_id, fecha_analisis DESC);

CREATE INDEX IF NOT EXISTS idx_lotes_estado
    ON lotes_analisis(estado, fecha_analisis DESC);

CREATE INDEX IF NOT EXISTS idx_archivos_lote_nombre
    ON archivos_inventario(lote_id, nombre_archivo);

CREATE INDEX IF NOT EXISTS idx_archivos_hash
    ON archivos_inventario(hash_sha256);

CREATE INDEX IF NOT EXISTS idx_ioc_archivo
    ON indicadores_ioc(archivo_id);

CREATE INDEX IF NOT EXISTS idx_ioc_valor
    ON indicadores_ioc(valor);

CREATE INDEX IF NOT EXISTS idx_ioc_lote_tipo
    ON indicadores_ioc(lote_id, tipo);

CREATE INDEX IF NOT EXISTS idx_alertas_archivo
    ON eventos_alertas(archivo_id);

CREATE INDEX IF NOT EXISTS idx_alertas_fecha
    ON eventos_alertas(timestamp_evento);

CREATE INDEX IF NOT EXISTS idx_alertas_lote_severidad
    ON eventos_alertas(lote_id, nivel_severidad);

CREATE INDEX IF NOT EXISTS idx_hashes_archivo
    ON hashes_integridad(archivo_id);
