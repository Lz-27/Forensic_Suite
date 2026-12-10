"""
Forensic Suite SOC — Servicio de Escaneo de Archivos
======================================================
Escanea recursivamente una carpeta y extrae metadatos de cada archivo.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime
from pathlib import Path

from app.core.logger import get_logger
from app.models.analysis import FileInventory

logger = get_logger("services.file_scanner")

# Extensiones excluidas del análisis de contenido (binarios grandes)
BINARY_EXTENSIONS = {
    ".exe",
    ".dll",
    ".so",
    ".bin",
    ".img",
    ".iso",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp",
    ".mp4",
    ".avi",
    ".mp3",
}


class FileScanner:
    """Escanea directorios y genera FileInventory por cada archivo."""

    def scan(self, folder_path: Path, batch_id: int) -> Generator[FileInventory, None, None]:
        """
        Genera objetos FileInventory para cada archivo encontrado.

        Args:
            folder_path: Carpeta raíz a escanear.
            batch_id: ID del lote actual.

        Yields:
            FileInventory con metadatos del archivo.
        """
        if not folder_path.exists():
            logger.error(f"Carpeta no existe: {folder_path}")
            return

        logger.info(f"Iniciando escaneo de: {folder_path}")
        for file_path in folder_path.rglob("*"):
            if not file_path.is_file():
                continue
            try:
                stat = file_path.stat()
                yield FileInventory(
                    id=0,  # Se asigna al insertar en BD
                    batch_id=batch_id,
                    filename=file_path.name,
                    relative_path=str(file_path.relative_to(folder_path)),
                    extension=file_path.suffix.lower() or "(sin extensión)",
                    size_bytes=stat.st_size,
                    modified_date=datetime.fromtimestamp(stat.st_mtime),
                    hash_sha256="",
                )
            except (OSError, PermissionError) as e:
                logger.warning(f"No se pudo leer {file_path}: {e}")

    def is_text_file(self, file_path: Path) -> bool:
        """Determina si un archivo es de texto (analizable)."""
        if file_path.suffix.lower() in BINARY_EXTENSIONS:
            return False
        try:
            with open(file_path, "rb") as f:
                chunk = f.read(1024)
                return b"\x00" not in chunk
        except Exception:
            return False

    def read_lines(self, file_path: Path, max_bytes: int = 10 * 1024 * 1024) -> list[str]:
        """
        Lee un archivo de texto línea a línea con manejo de encoding.

        Args:
            file_path: Ruta del archivo.
            max_bytes: Límite de lectura (default 10MB).

        Returns:
            Lista de líneas del archivo.
        """
        try:
            size = file_path.stat().st_size
            if size > max_bytes:
                logger.warning(f"Archivo grande ({size} bytes), truncando: {file_path.name}")
            for enc in ("utf-8", "latin-1", "cp1252"):
                try:
                    with open(file_path, encoding=enc, errors="replace") as f:
                        return f.readlines()
                except UnicodeDecodeError:
                    continue
        except Exception as e:
            logger.error(f"Error leyendo {file_path}: {e}")
        return []
