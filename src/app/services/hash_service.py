"""
Forensic Suite SOC — Servicio de Hash SHA-256
==============================================
Calcula hashes SHA-256 en bloques de 8192 bytes para archivos grandes.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from app.core.config import config
from app.core.logger import get_logger

logger = get_logger("services.hash_service")


class HashService:
    """Calcula y verifica hashes SHA-256 de archivos."""

    CHUNK_SIZE: int = config.HASH_CHUNK_SIZE  # 8192 bytes por defecto

    def calculate_sha256(self, file_path: Path) -> str:
        """
        Calcula el hash SHA-256 de un archivo en bloques.

        Args:
            file_path: Ruta absoluta del archivo.

        Returns:
            Hash SHA-256 hexadecimal o cadena vacía si hay error.
        """
        h = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(self.CHUNK_SIZE):
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError) as e:
            logger.error(f"Error calculando hash de {file_path}: {e}")
            return ""

    def verify(self, file_path: Path, expected_hash: str) -> bool:
        """
        Verifica si el hash actual de un archivo coincide con el esperado.

        Args:
            file_path: Ruta del archivo a verificar.
            expected_hash: Hash SHA-256 de referencia.

        Returns:
            True si el archivo es íntegro, False si fue modificado.
        """
        current = self.calculate_sha256(file_path)
        return current == expected_hash
