"""Configuración tipada con perfiles ``dev``, ``prod`` y ``air-gapped``.

La fuente de verdad es esta clase de ``pydantic-settings``. Las variables de
entorno usan el prefijo ``FORENSIC_`` y el delimitador anidado ``__``::

    FORENSIC_STORAGE__DB_PATH=data/caso.db
    FORENSIC_OBSERVABILITY__LOG_JSON=true

Los valores por defecto de cada perfil viven en ``config/profiles/*.env``. El
fichero ``.env`` del proyecto se carga al final y, al igual que las variables
de entorno reales, tiene prioridad sobre el perfil.
"""

from __future__ import annotations

import os
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROFILES_DIR = Path(__file__).resolve().parent / "profiles"


class Profile(StrEnum):
    """Perfiles de ejecución soportados."""

    DEV = "dev"
    PROD = "prod"
    AIR_GAPPED = "air-gapped"


class AppSettings(BaseModel):
    """Metadatos y modo de ejecución."""

    model_config = ConfigDict(extra="ignore")

    name: str = "Forensic Suite SOC"
    version: str = "2.0.0.dev0"
    mode: Literal["desktop", "cli", "api"] = "desktop"
    locale: str = "es"
    debug: bool = False


class ArchiveSettings(BaseModel):
    """Guardas anti zip-bomb y path traversal."""

    model_config = ConfigDict(extra="ignore")

    max_entries: int = Field(default=10_000, gt=0)
    max_ratio: int = Field(default=100, gt=0)
    max_uncompressed_mb: int = Field(default=4096, gt=0)


class IngestSettings(BaseModel):
    """Límites de lectura y streaming de evidencia."""

    model_config = ConfigDict(extra="ignore")

    max_file_mb: int = Field(default=2048, gt=0)
    max_line_kb: int = Field(default=64, gt=0)
    max_events_per_file: int = Field(default=5_000_000, gt=0)
    encodings: list[str] = Field(default_factory=lambda: ["utf-8", "cp1252", "latin-1"])
    archive: ArchiveSettings = Field(default_factory=ArchiveSettings)


class StorageSettings(BaseModel):
    """Persistencia SQLite y migraciones."""

    model_config = ConfigDict(extra="ignore")

    db_path: Path = Path("data/forensic_suite.db")
    migrations_dir: Path = Path("migrations")
    backup_dir: Path = Path("data/backup")
    evidence_dir: Path = Path("evidencias")
    export_dir: Path = Path("exports")
    vault_dir: Path = Path("vault")
    journal_mode: Literal["WAL", "DELETE", "TRUNCATE", "PERSIST", "MEMORY", "OFF"] = "WAL"
    synchronous: Literal["OFF", "NORMAL", "FULL", "EXTRA"] = "NORMAL"
    busy_timeout_ms: int = Field(default=5000, ge=0)
    cache_size_kb: int = Field(default=64_000, gt=0)
    batch_size: int = Field(default=2000, gt=0)
    retention_days: int = Field(default=365, gt=0)
    auto_migrate: bool = True
    backup_before_migration: bool = True


class SecuritySettings(BaseModel):
    """Parámetros de autenticación, custodia y auditoría."""

    model_config = ConfigDict(extra="ignore")

    kdf: Literal["argon2id", "bcrypt"] = "argon2id"
    min_password_length: int = Field(default=12, ge=8)
    max_failed_attempts: int = Field(default=5, ge=1)
    lockout_minutes: int = Field(default=15, ge=1)
    audit_chain: bool = True
    evidence_readonly: bool = True
    report_signing: Literal["required", "optional", "disabled"] = "optional"


class ProviderSettings(BaseModel):
    """Proveedor CTI deshabilitado por defecto (offline-first)."""

    model_config = ConfigDict(extra="ignore")

    enabled: bool = False
    key_ref: str | None = None
    rate_limit_per_minute: int = Field(default=4, ge=0)


class IntelSettings(BaseModel):
    """Threat Intelligence y GeoIP."""

    model_config = ConfigDict(extra="ignore")

    offline: bool = True
    geoip_db: Path = Path("resources/geoip/GeoLite2-City.mmdb")
    geoip_asn: Path = Path("resources/geoip/GeoLite2-ASN.mmdb")
    cache_ttl_hours: int = Field(default=168, gt=0)
    providers: dict[str, ProviderSettings] = Field(
        default_factory=lambda: {
            "virustotal": ProviderSettings(key_ref="keyring:forensic/virustotal"),
            "abuseipdb": ProviderSettings(key_ref="keyring:forensic/abuseipdb"),
        }
    )


class DetectionSettings(BaseModel):
    """Rutas y límites de los motores de detección."""

    model_config = ConfigDict(extra="ignore")

    sigma_dir: Path = Path("resources/sigma")
    yara_dir: Path = Path("resources/yara")
    correlation_dir: Path = Path("resources/correlation")
    ml_enabled: bool = False
    yara_timeout_s: int = Field(default=30, gt=0)


class ReportingSettings(BaseModel):
    """Plantillas y privacidad de los entregables."""

    model_config = ConfigDict(extra="ignore")

    template: str = "executive"
    locale: str = "es"
    redact_secrets: bool = True


class ObservabilitySettings(BaseModel):
    """Logging estructurado y rotación."""

    model_config = ConfigDict(extra="ignore")

    log_level: str = "INFO"
    log_json: bool = False
    log_dir: Path = Path("logs")
    log_file: str = "forensic_suite.log"
    rotation_max_bytes: int = Field(default=5 * 1024 * 1024, gt=0)
    rotation_backups: int = Field(default=3, ge=0)
    redact_secrets: bool = True


class Settings(BaseSettings):
    """Configuración raíz de la suite."""

    model_config = SettingsConfigDict(
        env_prefix="FORENSIC_",
        env_nested_delimiter="__",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    profile: Profile = Profile.DEV
    base_dir: Path = PROJECT_ROOT

    app: AppSettings = Field(default_factory=AppSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    ingest: IngestSettings = Field(default_factory=IngestSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    intel: IntelSettings = Field(default_factory=IntelSettings)
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    reporting: ReportingSettings = Field(default_factory=ReportingSettings)
    observability: ObservabilitySettings = Field(default_factory=ObservabilitySettings)

    @classmethod
    def load(
        cls,
        profile: str | Profile | None = None,
        env_file: str | Path | None = None,
    ) -> Settings:
        """Carga la configuración combinando perfil, ``.env`` y entorno real.

        Precedencia (de menor a mayor): defaults del modelo, fichero del perfil,
        ``.env`` del proyecto, variables de entorno del proceso y argumento
        ``profile`` explícito.
        """

        profile_name = profile or os.environ.get("FORENSIC_PROFILE") or Profile.DEV.value
        try:
            profile_enum = Profile(profile_name)
        except ValueError as exc:
            valid = ", ".join(p.value for p in Profile)
            raise ValueError(f"Perfil desconocido: {profile_name!r}. Válidos: {valid}") from exc

        env_files = [str(PROFILES_DIR / f"{profile_enum.value}.env")]
        user_env = Path(env_file) if env_file is not None else PROJECT_ROOT / ".env"
        if user_env.exists():
            env_files.append(str(user_env))

        return cls(profile=profile_enum, _env_file=tuple(env_files))  # type: ignore[call-arg]

    # ── Rutas resueltas ────────────────────────────────────────────────────
    def _resolve(self, path: Path) -> Path:
        return path if path.is_absolute() else (self.base_dir / path)

    @property
    def project_root(self) -> Path:
        return self.base_dir

    @property
    def resolved_db_path(self) -> Path:
        return self._resolve(self.storage.db_path)

    @property
    def resolved_migrations_dir(self) -> Path:
        return self._resolve(self.storage.migrations_dir)

    @property
    def resolved_backup_dir(self) -> Path:
        return self._resolve(self.storage.backup_dir)

    @property
    def resolved_log_dir(self) -> Path:
        return self._resolve(self.observability.log_dir)

    @property
    def resolved_export_dir(self) -> Path:
        return self._resolve(self.storage.export_dir)

    @property
    def resolved_evidence_dir(self) -> Path:
        return self._resolve(self.storage.evidence_dir)

    @property
    def resolved_vault_dir(self) -> Path:
        return self._resolve(self.storage.vault_dir)

    def ensure_directories(self) -> None:
        """Crea las carpetas operativas necesarias, sin tocar datos."""

        for path in (
            self.resolved_db_path.parent,
            self.resolved_backup_dir,
            self.resolved_log_dir,
            self.resolved_export_dir,
            self.resolved_evidence_dir,
            self.resolved_vault_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)

    def public_dict(self) -> dict[str, Any]:
        """Representación serializable sin secretos para ``config show``."""

        data = self.model_dump(mode="json")
        data["resolved"] = {
            "db_path": str(self.resolved_db_path),
            "migrations_dir": str(self.resolved_migrations_dir),
            "backup_dir": str(self.resolved_backup_dir),
            "log_dir": str(self.resolved_log_dir),
            "export_dir": str(self.resolved_export_dir),
        }
        return data


def load_settings(
    profile: str | Profile | None = None,
    env_file: str | Path | None = None,
) -> Settings:
    """Atajo para :meth:`Settings.load`."""

    return Settings.load(profile=profile, env_file=env_file)
