-- ============================================================================
-- 0001_baseline.sql — Línea base del esquema legado (v1).
-- ============================================================================
-- Es idempotente (CREATE ... IF NOT EXISTS) para que una base v1 existente se
-- pueda adoptar sin pérdida de datos. No crea usuarios ni credenciales: el
-- seeding se elimina en F1 y nunca forma parte de una migración.
-- ============================================================================

CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre      TEXT NOT NULL UNIQUE,
    permisos    TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS usuarios (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    salt            TEXT NOT NULL,
    rol_id          INTEGER NOT NULL REFERENCES roles(id),
    activo          INTEGER NOT NULL DEFAULT 1,
    creado_en       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS auditoria_sesiones (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id      INTEGER NOT NULL REFERENCES usuarios(id),
    inicio_sesion   TEXT NOT NULL,
    fin_sesion      TEXT,
    ip_maquina      TEXT,
    acciones        TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS lotes_analisis (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id      INTEGER NOT NULL REFERENCES usuarios(id),
    ruta_carpeta    TEXT NOT NULL,
    fecha_analisis  TEXT NOT NULL DEFAULT (datetime('now')),
    total_archivos  INTEGER NOT NULL DEFAULT 0,
    total_iocs      INTEGER NOT NULL DEFAULT 0,
    total_alertas   INTEGER NOT NULL DEFAULT 0,
    estado          TEXT NOT NULL DEFAULT 'Pendiente'
);

CREATE TABLE IF NOT EXISTS archivos_inventario (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id             INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    nombre_archivo      TEXT NOT NULL,
    ruta_relativa       TEXT NOT NULL,
    extension           TEXT NOT NULL,
    tamano_bytes        INTEGER NOT NULL,
    fecha_modificacion  TEXT,
    hash_sha256         TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS indicadores_ioc (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id         INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    archivo_id      INTEGER NOT NULL REFERENCES archivos_inventario(id) ON DELETE CASCADE,
    tipo            TEXT NOT NULL,
    valor           TEXT NOT NULL,
    frecuencia      INTEGER NOT NULL DEFAULT 1,
    linea_numero    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS eventos_alertas (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id             INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    archivo_id          INTEGER NOT NULL REFERENCES archivos_inventario(id) ON DELETE CASCADE,
    nivel_severidad     TEXT NOT NULL,
    regla_id            TEXT NOT NULL,
    regla_nombre        TEXT NOT NULL,
    linea_contenido     TEXT NOT NULL,
    linea_numero        INTEGER NOT NULL,
    timestamp_evento    TEXT
);

CREATE TABLE IF NOT EXISTS hashes_integridad (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    lote_id             INTEGER NOT NULL REFERENCES lotes_analisis(id) ON DELETE CASCADE,
    archivo_id          INTEGER NOT NULL REFERENCES archivos_inventario(id) ON DELETE CASCADE,
    hash_sha256         TEXT NOT NULL,
    calculado_en        TEXT NOT NULL DEFAULT (datetime('now')),
    estado_verificacion TEXT NOT NULL DEFAULT 'OK'
);

CREATE TABLE IF NOT EXISTS app_settings (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ioc_lote ON indicadores_ioc(lote_id);
CREATE INDEX IF NOT EXISTS idx_ioc_tipo ON indicadores_ioc(tipo);
CREATE INDEX IF NOT EXISTS idx_alertas_lote ON eventos_alertas(lote_id);
CREATE INDEX IF NOT EXISTS idx_alertas_severidad ON eventos_alertas(nivel_severidad);
CREATE INDEX IF NOT EXISTS idx_archivos_lote ON archivos_inventario(lote_id);
