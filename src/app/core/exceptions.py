"""
Forensic Suite SOC — Módulo Core: Excepciones Personalizadas
=============================================================
Jerarquía de excepciones del dominio de negocio.
"""

from __future__ import annotations


class ForensicSuiteError(Exception):
    """Excepción base de la aplicación."""


class AuthenticationError(ForensicSuiteError):
    """Credenciales inválidas o sesión expirada."""


class PermissionError(ForensicSuiteError):
    """El rol del usuario no tiene permisos para la operación."""


class AnalysisError(ForensicSuiteError):
    """Error durante el proceso de análisis forense."""


class ExportError(ForensicSuiteError):
    """Error durante la exportación de entregables."""


class DatabaseError(ForensicSuiteError):
    """Error de operación en la base de datos."""


class IntegrityError(ForensicSuiteError):
    """Error de verificación de integridad (hash mismatch)."""


class ConfigurationError(ForensicSuiteError):
    """Error en la configuración de la aplicación."""
