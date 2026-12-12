-- ============================================================================
-- 0004_core_schema.sql — Esquema núcleo v2 (F2-05)
-- ============================================================================
-- Aditiva e idempotente. Convive con el esquema legado (0001-0003) sin
-- renombrar ni eliminar tablas: la UI actual sigue funcionando mientras el
-- núcleo headless escribe en las tablas nuevas.
--
-- Notas de integración:
-- * Las claves de usuario referencian ``usuarios(id)``, tabla vigente en la
--   línea base; no se duplica el modelo de identidad.
-- * ``events_fts`` es una tabla FTS5 con contenido externo y triggers de
--   sincronización para que la búsqueda full-text no requiera backfill manual.
-- * ``audit_log`` es append-only mediante triggers que abortan UPDATE/DELETE.
-- ============================================================================

-- Casos y pertenencia ---------------------------------------------------------
CREATE TABLE IF NOT EXISTS cases (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number     TEXT NOT NULL UNIQUE,
    title           TEXT NOT NULL,
    client          TEXT,
    lead_user_id    INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    status          TEXT NOT NULL DEFAULT 'new',
    priority        TEXT NOT NULL DEFAULT 'medium',
    classification  TEXT,
    description     TEXT,
    created_at      TEXT NOT NULL,
    closed_at       TEXT
);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_lead ON cases(lead_user_id);

CREATE TABLE IF NOT EXISTS case_members (
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    role            TEXT NOT NULL,
    PRIMARY KEY (case_id, user_id)
);

-- Lotes de ingesta y evidencia -------------------------------------------------
CREATE TABLE IF NOT EXISTS batches (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES usuarios(id),
    source_path     TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    status          TEXT NOT NULL,
    stats_json      TEXT NOT NULL DEFAULT '{}',
    tool_version    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_batches_case ON batches(case_id, started_at DESC);

CREATE TABLE IF NOT EXISTS evidence (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    batch_id        INTEGER REFERENCES batches(id) ON DELETE CASCADE,
    original_path   TEXT NOT NULL,
    stored_path     TEXT,
    filename        TEXT NOT NULL,
    extension       TEXT,
    size_bytes      INTEGER NOT NULL,
    mtime           TEXT,
    atime           TEXT,
    ctime           TEXT,
    sha256          TEXT NOT NULL,
    sha512          TEXT NOT NULL,
    md5             TEXT,
    mime            TEXT,
    is_encrypted    INTEGER NOT NULL DEFAULT 0,
    truncated       INTEGER NOT NULL DEFAULT 0,
    custody_status  TEXT NOT NULL DEFAULT 'acquired'
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256);
CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_case_batch_sha256
    ON evidence(case_id, COALESCE(batch_id, 0), sha256);

-- Eventos normalizados ---------------------------------------------------------
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    batch_id        INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    evidence_id     INTEGER REFERENCES evidence(id) ON DELETE SET NULL,
    ts_utc          TEXT,
    ts_raw          TEXT,
    ingested_at     TEXT NOT NULL,
    source_type     TEXT NOT NULL,
    parser          TEXT NOT NULL,
    host            TEXT,
    user_name       TEXT,
    src_ip          TEXT,
    dst_ip          TEXT,
    src_port        INTEGER,
    dst_port        INTEGER,
    protocol        TEXT,
    action          TEXT,
    outcome         TEXT NOT NULL DEFAULT 'unknown',
    severity        TEXT NOT NULL,
    message         TEXT NOT NULL,
    raw             TEXT NOT NULL,
    fields_json     TEXT NOT NULL DEFAULT '{}',
    rule_ids        TEXT NOT NULL DEFAULT '[]',
    technique_ids   TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_events_case_ts ON events(case_id, ts_utc);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(case_id, src_ip);
CREATE INDEX IF NOT EXISTS idx_events_dst ON events(case_id, dst_ip);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(case_id, user_name);
CREATE INDEX IF NOT EXISTS idx_events_batch ON events(batch_id);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(case_id, severity);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    message,
    raw,
    host,
    user_name,
    src_ip,
    dst_ip,
    content='events',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS events_fts_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, message, raw, host, user_name, src_ip, dst_ip)
    VALUES (new.id, new.message, new.raw, new.host, new.user_name, new.src_ip, new.dst_ip);
END;

CREATE TRIGGER IF NOT EXISTS events_fts_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, message, raw, host, user_name, src_ip, dst_ip)
    VALUES ('delete', old.id, old.message, old.raw, old.host, old.user_name, old.src_ip, old.dst_ip);
END;

CREATE TRIGGER IF NOT EXISTS events_fts_au AFTER UPDATE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, message, raw, host, user_name, src_ip, dst_ip)
    VALUES ('delete', old.id, old.message, old.raw, old.host, old.user_name, old.src_ip, old.dst_ip);
    INSERT INTO events_fts(rowid, message, raw, host, user_name, src_ip, dst_ip)
    VALUES (new.id, new.message, new.raw, new.host, new.user_name, new.src_ip, new.dst_ip);
END;

-- Indicadores de compromiso ----------------------------------------------------
CREATE TABLE IF NOT EXISTS iocs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    type            TEXT NOT NULL,
    value           TEXT NOT NULL,
    value_norm      TEXT NOT NULL,
    first_seen      TEXT,
    last_seen       TEXT,
    count           INTEGER NOT NULL DEFAULT 1,
    risk_score      INTEGER NOT NULL DEFAULT 0,
    confidence      REAL NOT NULL DEFAULT 0,
    classification  TEXT,
    sources_json    TEXT NOT NULL DEFAULT '[]',
    UNIQUE (case_id, type, value_norm)
);

CREATE INDEX IF NOT EXISTS idx_iocs_case_type ON iocs(case_id, type);

CREATE TABLE IF NOT EXISTS ioc_occurrences (
    ioc_id          INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    event_id        INTEGER REFERENCES events(id) ON DELETE CASCADE,
    evidence_id     INTEGER REFERENCES evidence(id) ON DELETE CASCADE,
    line_no         INTEGER,
    PRIMARY KEY (ioc_id, event_id, line_no)
);

CREATE INDEX IF NOT EXISTS idx_ioc_occurrences_event ON ioc_occurrences(event_id);

-- Reglas, alertas y ciclo de vida ---------------------------------------------
CREATE TABLE IF NOT EXISTS rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT NOT NULL,
    name            TEXT NOT NULL,
    source_path     TEXT,
    content         TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    severity        TEXT,
    techniques_json TEXT NOT NULL DEFAULT '[]',
    version         TEXT,
    updated_at      TEXT NOT NULL,
    UNIQUE (kind, name, source_path)
);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    rule_id         TEXT NOT NULL,
    event_id        INTEGER REFERENCES events(id) ON DELETE SET NULL,
    ts_utc          TEXT,
    severity        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'new',
    assignee_id     INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    title           TEXT NOT NULL,
    description     TEXT,
    technique_ids   TEXT NOT NULL DEFAULT '[]',
    risk_score      INTEGER NOT NULL DEFAULT 0,
    confidence      REAL NOT NULL DEFAULT 0,
    dedup_key       TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(case_id, dedup_key);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(case_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_event ON alerts(event_id);

CREATE TABLE IF NOT EXISTS alert_comments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id        INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES usuarios(id),
    body            TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_comments_alert ON alert_comments(alert_id, created_at);

CREATE TABLE IF NOT EXISTS alert_transitions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id        INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    from_status     TEXT,
    to_status       TEXT NOT NULL,
    user_id         INTEGER NOT NULL REFERENCES usuarios(id),
    comment         TEXT,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_transitions_alert ON alert_transitions(alert_id, created_at);

-- CTI / GeoIP ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_cache (
    provider        TEXT NOT NULL,
    indicator       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    fetched_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    status          TEXT NOT NULL,
    http_status     INTEGER,
    payload_json    TEXT NOT NULL,
    PRIMARY KEY (provider, indicator, kind)
);

CREATE INDEX IF NOT EXISTS idx_cti_cache_expires ON cti_cache(expires_at);

CREATE TABLE IF NOT EXISTS geoip_cache (
    ip              TEXT PRIMARY KEY,
    country         TEXT,
    city            TEXT,
    asn             INTEGER,
    org             TEXT,
    latitude        REAL,
    longitude       REAL,
    updated_at      TEXT NOT NULL
);

-- Hallazgos y reportes ---------------------------------------------------------
CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    category        TEXT NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    control_ref     TEXT,
    evidence_ref    TEXT,
    description     TEXT,
    remediation     TEXT,
    status          TEXT NOT NULL DEFAULT 'open',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id, status, severity);

CREATE TABLE IF NOT EXISTS reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    format          TEXT NOT NULL,
    path            TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    signature_path  TEXT,
    generated_by    INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    generated_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_case ON reports(case_id, generated_at DESC);

-- Auditoría tamper-evident -----------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    user_id         INTEGER,
    action          TEXT NOT NULL,
    entity          TEXT,
    entity_id       TEXT,
    before_json     TEXT,
    after_json      TEXT,
    prev_hash       TEXT NOT NULL,
    hash            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_log_entity ON audit_log(entity, entity_id);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- Jobs de migración y backfill reanudable --------------------------------------
CREATE TABLE IF NOT EXISTS migration_jobs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    cursor          TEXT,
    total           INTEGER NOT NULL DEFAULT 0,
    processed       INTEGER NOT NULL DEFAULT 0,
    started_at      TEXT,
    updated_at      TEXT NOT NULL,
    finished_at     TEXT,
    detail_json     TEXT NOT NULL DEFAULT '{}',
    UNIQUE (name)
);
