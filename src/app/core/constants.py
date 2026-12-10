"""
Forensic Suite SOC — Módulo Core: Constantes y Reglas SIEM
===========================================================
Define enums, patrones regex compilados y reglas de detección del motor SIEM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

# ─── Enumeraciones ────────────────────────────────────────────────────────────


class Severity(str, Enum):
    """Niveles de severidad para alertas del motor SIEM."""

    LOW = "Bajo"
    MEDIUM = "Medio"
    HIGH = "Alto"
    CRITICAL = "Crítico"


class IoCType(str, Enum):
    """Tipos de Indicadores de Compromiso extraíbles."""

    IP = "IP"
    EMAIL = "Email"
    URL = "URL"


class Theme(str, Enum):
    """Temas visuales disponibles en la aplicación."""

    LIGHT = "light"
    DARK = "dark"
    NAVY = "navy"


class Role(str, Enum):
    """Roles de usuario del sistema."""

    ADMIN = "Administrador"
    ANALYST = "Analista Forense"
    AUDITOR = "Auditor"


class AnalysisStatus(str, Enum):
    """Estado de un lote de análisis."""

    PENDING = "Pendiente"
    RUNNING = "Ejecutando"
    COMPLETED = "Completado"
    FAILED = "Fallido"


# ─── Expresiones Regulares Compiladas ─────────────────────────────────────────


class Patterns:
    """Patrones regex compilados para extracción de IoCs."""

    # IPv4 válida (excluye loopback y privadas si se desea filtrar en servicio)
    IP_V4: re.Pattern = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    )

    # Email RFC-compliant simplificado
    EMAIL: re.Pattern = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")

    # URLs con esquema HTTP/HTTPS/FTP
    URL: re.Pattern = re.compile(
        r"https?://(?:[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+)", re.IGNORECASE
    )


# ─── Reglas del Motor SIEM ────────────────────────────────────────────────────


@dataclass(frozen=True)
class SiemRule:
    """Define una regla de detección para el motor de alertas."""

    rule_id: str
    name: str
    pattern: re.Pattern
    severity: Severity
    description: str


SIEM_RULES: list[SiemRule] = [
    SiemRule(
        rule_id="SSH_BRUTE_FORCE",
        name="Fuerza Bruta SSH",
        pattern=re.compile(r"Failed password for .* from", re.IGNORECASE),
        severity=Severity.CRITICAL,
        description="Múltiples intentos fallidos de autenticación SSH detectados",
    ),
    SiemRule(
        rule_id="SSH_INVALID_USER",
        name="Usuario SSH Inválido",
        pattern=re.compile(r"Invalid user .* from", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Intento de login SSH con usuario inexistente",
    ),
    SiemRule(
        rule_id="SQL_INJECTION",
        name="Intento de SQL Injection",
        pattern=re.compile(
            r"(UNION\s+SELECT|DROP\s+TABLE|INSERT\s+INTO|SELECT\s+\*|"
            r"OR\s+1=1|EXEC\s*\(|xp_cmdshell|information_schema)",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        description="Patrón de inyección SQL detectado en logs de acceso",
    ),
    SiemRule(
        rule_id="HTTP_4XX",
        name="Error HTTP Cliente (4xx)",
        pattern=re.compile(r"HTTP/[\d.]+ [45]\d{2}"),
        severity=Severity.MEDIUM,
        description="Errores HTTP de cliente que pueden indicar escaneo o fuerza bruta",
    ),
    SiemRule(
        rule_id="HTTP_5XX",
        name="Error HTTP Servidor (5xx)",
        pattern=re.compile(r"HTTP/[\d.]+ 5\d{2}"),
        severity=Severity.HIGH,
        description="Errores de servidor que pueden indicar explotación exitosa",
    ),
    SiemRule(
        rule_id="PRIV_ESCALATION",
        name="Escalación de Privilegios",
        pattern=re.compile(
            r"(sudo\s+su|chmod\s+777|NOPASSWD|passwd\s+root|visudo|pkexec)", re.IGNORECASE
        ),
        severity=Severity.CRITICAL,
        description="Comandos de escalación de privilegios detectados",
    ),
    SiemRule(
        rule_id="MALWARE_SIGNATURE",
        name="Firma de Malware",
        pattern=re.compile(
            r"(\.exe|\.bat|\.vbs|\.ps1|cmd\.exe|powershell|wscript|cscript|"
            r"mshta|regsvr32|certutil|bitsadmin)",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        description="Referencia a ejecutable o herramienta de ataque",
    ),
    SiemRule(
        rule_id="RECON_SCAN",
        name="Reconocimiento Activo",
        pattern=re.compile(
            r"(nmap|masscan|nikto|dirb|gobuster|dirsearch|sqlmap|hydra|metasploit)", re.IGNORECASE
        ),
        severity=Severity.HIGH,
        description="Herramienta de reconocimiento o ataque detectada en logs",
    ),
    SiemRule(
        rule_id="DATA_EXFIL",
        name="Posible Exfiltración de Datos",
        pattern=re.compile(r"(wget|curl|ftp|scp|rsync).*\.(zip|tar|gz|7z|rar)", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Transferencia de archivos comprimidos que puede indicar exfiltración",
    ),
]

# Mapa rápido de acceso por rule_id
SIEM_RULES_MAP: dict[str, SiemRule] = {r.rule_id: r for r in SIEM_RULES}

# Colores de severidad por tema (para uso en UI)
SEVERITY_COLORS = {
    Severity.LOW: {"dark": "#2ED573", "light": "#059669", "navy": "#64FFDA"},
    Severity.MEDIUM: {"dark": "#FFA502", "light": "#D97706", "navy": "#FFD60A"},
    Severity.HIGH: {"dark": "#FF6B35", "light": "#EA580C", "navy": "#FF9F43"},
    Severity.CRITICAL: {"dark": "#FF4757", "light": "#DC2626", "navy": "#FF4757"},
}
