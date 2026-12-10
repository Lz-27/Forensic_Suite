"""
Forensic Suite SOC — Punto de Entrada Principal
================================================
Inicializa la aplicación PyQt6, la base de datos y el flujo de login.
"""

from __future__ import annotations

import os
import sys

# Asegurar que el directorio raíz esté en el path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import uuid
from datetime import datetime

from app.core.config import config
from app.core.constants import Theme
from app.core.logger import app_logger as logger
from app.models.user import SessionModel
from app.repositories.database import db_manager
from app.repositories.user_repository import AuditRepository, UserRepository
from app.ui.components.icons import icon
from app.ui.themes import tokens
from app.ui.themes.theme_manager import ThemeManager
from app.ui.views.login_view import LoginView
from app.ui.views.main_window import MainWindow
from forensic_core.config import load_settings
from forensic_core.storage.migrations import MigrationError, MigrationRunner
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication


class ForensicSuiteApp:
    """Controlador de la aplicación — gestiona login y transición al main window."""

    def __init__(self, app: QApplication):
        self.app = app
        self._user_repo = UserRepository()
        self._audit_repo = AuditRepository()
        self._login_view: LoginView | None = None
        self._main_window: MainWindow | None = None
        self._session: SessionModel | None = None
        self._session_record_id: int | None = None
        self._actions: list[str] = []

    def start(self) -> None:
        """Muestra la pantalla de login."""
        ThemeManager.apply(Theme.DARK, self.app)
        self._login_view = LoginView()
        self._login_view.setWindowTitle("Forensic Suite SOC — Acceso seguro")
        self._login_view.setMinimumSize(980, 640)
        self._login_view.resize(1140, 720)
        self._login_view.login_requested.connect(self._handle_login)
        self._login_view.show()

    def _handle_login(self, username: str, password: str) -> None:
        """Autentica al usuario y abre el main window si tiene éxito."""
        user = self._user_repo.authenticate(username, password)
        if not user:
            self._login_view.show_error("Credenciales incorrectas. Intente nuevamente.")
            logger.warning(f"Intento de login fallido: {username}")
            return

        # Crear sesión
        self._session = SessionModel(
            user_id=user.id,
            username=user.username,
            role=user.role,
            login_time=datetime.now(),
            session_id=str(uuid.uuid4())[:8],
        )
        self._session_record_id = self._audit_repo.create_session(user.id)
        logger.info(f"Login exitoso: {username} [{user.role.value}]")

        # Abrir main window
        self._main_window = MainWindow(self._session)
        self._main_window.logout_requested.connect(self._handle_logout)
        self._main_window.showMaximized()
        self._login_view.close()

    def _handle_logout(self) -> None:
        """Cierra la sesión y vuelve al login."""
        if self._session_record_id:
            self._actions.append(f"Logout: {datetime.now().isoformat()}")
            self._audit_repo.close_session(self._session_record_id, self._actions)

        logger.info(f"Sesión cerrada: {self._session.username if self._session else '?'}")
        self._session = None
        self._session_record_id = None

        # Reiniciar login
        self.start()


def main() -> int:
    """Punto de entrada principal."""
    # Inicializar base de datos antes de la app Qt
    try:
        db_manager.initialize()
        logger.info("Base de datos inicializada correctamente")
    except Exception as e:
        print(f"ERROR CRÍTICO: No se pudo inicializar la base de datos: {e}")
        return 1

    # F0: adoptar/migrar el esquema con backup e integrity_check antes de abrir la UI.
    try:
        settings = load_settings()
        if settings.storage.auto_migrate:
            report = MigrationRunner(
                config.DB_PATH,
                backup_dir=config.BASE_DIR / "data" / "backup",
                backup_before_migration=True,
            ).migrate()
            if report.applied:
                applied = ", ".join(f"{item.version:04d}" for item in report.applied)
                logger.info(f"Migraciones aplicadas: {applied}")
            else:
                logger.info("Esquema de base de datos al día")
    except MigrationError as e:
        print(f"ERROR CRÍTICO: migración de base de datos fallida: {e}")
        return 1

    # Crear aplicación Qt
    app = QApplication(sys.argv)
    app.setApplicationName("Forensic Suite SOC")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("SOC Security Team")

    # Fuente global
    font = QFont("Segoe UI Variable Text", 10)
    app.setFont(font)
    app.setWindowIcon(icon("logo", tokens.palette()["accent"], 64))

    # High DPI handles automatically in PyQt6

    forensic_app = ForensicSuiteApp(app)
    forensic_app.start()

    logger.info("Forensic Suite SOC iniciado.")
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
