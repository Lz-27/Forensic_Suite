-- ============================================================================
-- 0002_security_hardening.sql — Columnas de lockout, MFA e historial (F1-02/F1-03)
-- ============================================================================
-- Migración puramente aditiva sobre la línea base v1. No crea usuarios ni
-- credenciales: un despliegue nuevo arranca sin cuentas seed.
--
-- * failed_attempts / locked_until: bloqueo configurable por intentos.
-- * must_change_password / password_changed_at: caducidad y cambio forzado.
-- * mfa_secret / mfa_enabled / recovery_codes: TOTP cifrado en reposo.
-- * password_history: evita reutilizar contraseñas recientes.
-- * security_events: auditoría de autenticación y denegaciones RBAC.
-- ============================================================================

ALTER TABLE usuarios ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usuarios ADD COLUMN locked_until TEXT;
ALTER TABLE usuarios ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usuarios ADD COLUMN password_changed_at TEXT;
ALTER TABLE usuarios ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usuarios ADD COLUMN mfa_secret TEXT;
ALTER TABLE usuarios ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE usuarios ADD COLUMN last_login_at TEXT;

CREATE TABLE IF NOT EXISTS password_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id      INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    password_hash   TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS security_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id      INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    username        TEXT,
    event_type      TEXT NOT NULL,
    severity        TEXT NOT NULL DEFAULT 'info',
    source_ip       TEXT,
    detail          TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_password_history_usuario
    ON password_history(usuario_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_usuario
    ON security_events(usuario_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_tipo
    ON security_events(event_type, created_at DESC);
