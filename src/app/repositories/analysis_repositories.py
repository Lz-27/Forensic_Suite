"""
Forensic Suite SOC — Repositorios: Lotes, Inventario, IoCs, Alertas, Hashes
=============================================================================
"""

from __future__ import annotations

import contextlib
from datetime import datetime

from app.core.constants import AnalysisStatus, IoCType, Severity
from app.core.logger import get_logger
from app.models.alert import AlertEvent
from app.models.analysis import AnalysisBatch, FileInventory
from app.models.integrity import HashRecord
from app.models.ioc import IoCRecord
from app.repositories.database import db_manager

logger = get_logger("repositories.analysis")


class BatchRepository:
    """CRUD de lotes de análisis."""

    def create(self, user_id: int, folder_path: str) -> int:
        with db_manager.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO lotes_analisis (usuario_id, ruta_carpeta, fecha_analisis, estado)
                   VALUES (?, ?, ?, ?)""",
                (user_id, folder_path, datetime.now().isoformat(), AnalysisStatus.RUNNING.value),
            )
            return cur.lastrowid

    def update_stats(
        self,
        batch_id: int,
        total_files: int,
        total_iocs: int,
        total_alerts: int,
        status: AnalysisStatus,
    ) -> None:
        with db_manager.get_connection() as conn:
            conn.execute(
                """UPDATE lotes_analisis
                   SET total_archivos=?, total_iocs=?, total_alertas=?, estado=?
                   WHERE id=?""",
                (total_files, total_iocs, total_alerts, status.value, batch_id),
            )

    def get_all(self) -> list[AnalysisBatch]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM lotes_analisis ORDER BY fecha_analisis DESC"
            ).fetchall()
            return [self._row_to_model(r) for r in rows]

    def get_by_id(self, batch_id: int) -> AnalysisBatch | None:
        with db_manager.get_connection() as conn:
            row = conn.execute("SELECT * FROM lotes_analisis WHERE id=?", (batch_id,)).fetchone()
            return self._row_to_model(row) if row else None

    def get_latest(self) -> AnalysisBatch | None:
        with db_manager.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM lotes_analisis WHERE estado=? ORDER BY id DESC LIMIT 1",
                (AnalysisStatus.COMPLETED.value,),
            ).fetchone()
            return self._row_to_model(row) if row else None

    @staticmethod
    def _row_to_model(r) -> AnalysisBatch:
        return AnalysisBatch(
            id=r["id"],
            user_id=r["usuario_id"],
            folder_path=r["ruta_carpeta"],
            analysis_date=datetime.fromisoformat(r["fecha_analisis"]),
            total_files=r["total_archivos"],
            total_iocs=r["total_iocs"],
            total_alerts=r["total_alertas"],
            status=AnalysisStatus(r["estado"]),
        )


class InventoryRepository:
    """CRUD de archivos inventariados."""

    def bulk_insert(self, files: list[FileInventory]) -> None:
        rows = [
            (
                f.batch_id,
                f.filename,
                f.relative_path,
                f.extension,
                f.size_bytes,
                f.modified_date.isoformat() if f.modified_date else None,
                f.hash_sha256,
            )
            for f in files
        ]
        with db_manager.get_connection() as conn:
            conn.executemany(
                """INSERT INTO archivos_inventario
                   (lote_id, nombre_archivo, ruta_relativa, extension,
                    tamano_bytes, fecha_modificacion, hash_sha256)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )

    def insert_one(self, f: FileInventory) -> int:
        with db_manager.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO archivos_inventario
                   (lote_id, nombre_archivo, ruta_relativa, extension,
                    tamano_bytes, fecha_modificacion, hash_sha256)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    f.batch_id,
                    f.filename,
                    f.relative_path,
                    f.extension,
                    f.size_bytes,
                    f.modified_date.isoformat() if f.modified_date else None,
                    f.hash_sha256,
                ),
            )
            return cur.lastrowid

    def get_by_batch(self, batch_id: int) -> list[FileInventory]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archivos_inventario WHERE lote_id=? ORDER BY nombre_archivo",
                (batch_id,),
            ).fetchall()
            return [self._row_to_model(r) for r in rows]

    def update_hash(self, file_id: int, hash_sha256: str) -> None:
        with db_manager.get_connection() as conn:
            conn.execute(
                "UPDATE archivos_inventario SET hash_sha256=? WHERE id=?", (hash_sha256, file_id)
            )

    @staticmethod
    def _row_to_model(r) -> FileInventory:
        mod = None
        if r["fecha_modificacion"]:
            try:
                mod = datetime.fromisoformat(r["fecha_modificacion"])
            except ValueError:
                mod = datetime.now()
        return FileInventory(
            id=r["id"],
            batch_id=r["lote_id"],
            filename=r["nombre_archivo"],
            relative_path=r["ruta_relativa"],
            extension=r["extension"],
            size_bytes=r["tamano_bytes"],
            modified_date=mod,
            hash_sha256=r["hash_sha256"] or "",
        )


class IoCRepository:
    """CRUD de Indicadores de Compromiso."""

    def bulk_insert(self, iocs: list[IoCRecord]) -> None:
        rows = [
            (i.batch_id, i.file_id, i.ioc_type.value, i.value, i.frequency, i.line_number)
            for i in iocs
        ]
        with db_manager.get_connection() as conn:
            conn.executemany(
                """INSERT INTO indicadores_ioc
                   (lote_id, archivo_id, tipo, valor, frecuencia, linea_numero)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                rows,
            )

    def get_by_batch(self, batch_id: int, ioc_type: IoCType | None = None) -> list[IoCRecord]:
        with db_manager.get_connection() as conn:
            if ioc_type:
                rows = conn.execute(
                    """SELECT i.*, a.nombre_archivo FROM indicadores_ioc i
                       JOIN archivos_inventario a ON i.archivo_id = a.id
                       WHERE i.lote_id=? AND i.tipo=?
                       ORDER BY i.frecuencia DESC""",
                    (batch_id, ioc_type.value),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT i.*, a.nombre_archivo FROM indicadores_ioc i
                       JOIN archivos_inventario a ON i.archivo_id = a.id
                       WHERE i.lote_id=?
                       ORDER BY i.tipo, i.frecuencia DESC""",
                    (batch_id,),
                ).fetchall()
            return [self._row_to_model(r) for r in rows]

    def get_top_ips(self, batch_id: int, limit: int = 10) -> list[tuple[str, int]]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                """SELECT valor, SUM(frecuencia) as total FROM indicadores_ioc
                   WHERE lote_id=? AND tipo='IP'
                   GROUP BY valor ORDER BY total DESC LIMIT ?""",
                (batch_id, limit),
            ).fetchall()
            return [(r["valor"], r["total"]) for r in rows]

    @staticmethod
    def _row_to_model(r) -> IoCRecord:
        return IoCRecord(
            id=r["id"],
            batch_id=r["lote_id"],
            file_id=r["archivo_id"],
            ioc_type=IoCType(r["tipo"]),
            value=r["valor"],
            frequency=r["frecuencia"],
            line_number=r["linea_numero"],
            filename=r["nombre_archivo"] if "nombre_archivo" in r.keys() else "",  # noqa: SIM118
        )


class AlertRepository:
    """CRUD de alertas SIEM."""

    def bulk_insert(self, alerts: list[AlertEvent]) -> None:
        rows = [
            (
                a.batch_id,
                a.file_id,
                a.severity.value,
                a.rule_id,
                a.rule_name,
                a.line_content,
                a.line_number,
                a.event_timestamp.isoformat() if a.event_timestamp else None,
            )
            for a in alerts
        ]
        with db_manager.get_connection() as conn:
            conn.executemany(
                """INSERT INTO eventos_alertas
                   (lote_id, archivo_id, nivel_severidad, regla_id, regla_nombre,
                    linea_contenido, linea_numero, timestamp_evento)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )

    def get_by_batch(self, batch_id: int, severity: Severity | None = None) -> list[AlertEvent]:
        with db_manager.get_connection() as conn:
            if severity:
                rows = conn.execute(
                    """SELECT e.*, a.nombre_archivo FROM eventos_alertas e
                       JOIN archivos_inventario a ON e.archivo_id = a.id
                       WHERE e.lote_id=? AND e.nivel_severidad=?
                       ORDER BY e.id DESC""",
                    (batch_id, severity.value),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT e.*, a.nombre_archivo FROM eventos_alertas e
                       JOIN archivos_inventario a ON e.archivo_id = a.id
                       WHERE e.lote_id=?
                       ORDER BY e.id DESC""",
                    (batch_id,),
                ).fetchall()
            return [self._row_to_model(r) for r in rows]

    def get_counts_by_severity(self, batch_id: int) -> dict[str, int]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                """SELECT nivel_severidad, COUNT(*) as cnt FROM eventos_alertas
                   WHERE lote_id=? GROUP BY nivel_severidad""",
                (batch_id,),
            ).fetchall()
            return {r["nivel_severidad"]: r["cnt"] for r in rows}

    @staticmethod
    def _row_to_model(r) -> AlertEvent:
        ts = None
        if r["timestamp_evento"]:
            with contextlib.suppress(ValueError):
                ts = datetime.fromisoformat(r["timestamp_evento"])
        return AlertEvent(
            id=r["id"],
            batch_id=r["lote_id"],
            file_id=r["archivo_id"],
            severity=Severity(r["nivel_severidad"]),
            rule_id=r["regla_id"],
            rule_name=r["regla_nombre"],
            line_content=r["linea_contenido"],
            line_number=r["linea_numero"],
            event_timestamp=ts,
            filename=r["nombre_archivo"] if "nombre_archivo" in r.keys() else "",  # noqa: SIM118
        )


class HashRepository:
    """CRUD de hashes de integridad."""

    def bulk_insert(self, records: list[HashRecord]) -> None:
        rows = [
            (
                r.batch_id,
                r.file_id,
                r.hash_sha256,
                r.calculated_at.isoformat(),
                r.verification_status,
            )
            for r in records
        ]
        with db_manager.get_connection() as conn:
            conn.executemany(
                """INSERT INTO hashes_integridad
                   (lote_id, archivo_id, hash_sha256, calculado_en, estado_verificacion)
                   VALUES (?, ?, ?, ?, ?)""",
                rows,
            )

    def get_by_batch(self, batch_id: int) -> list[HashRecord]:
        with db_manager.get_connection() as conn:
            rows = conn.execute(
                """SELECT h.*, a.nombre_archivo FROM hashes_integridad h
                   JOIN archivos_inventario a ON h.archivo_id = a.id
                   WHERE h.lote_id=?""",
                (batch_id,),
            ).fetchall()
            return [self._row_to_model(r) for r in rows]

    def get_hash_for_file(self, filename: str, batch_id: int) -> str | None:
        with db_manager.get_connection() as conn:
            row = conn.execute(
                """SELECT h.hash_sha256 FROM hashes_integridad h
                   JOIN archivos_inventario a ON h.archivo_id = a.id
                   WHERE h.lote_id=? AND a.nombre_archivo=?""",
                (batch_id, filename),
            ).fetchone()
            return row["hash_sha256"] if row else None

    @staticmethod
    def _row_to_model(r) -> HashRecord:
        return HashRecord(
            id=r["id"],
            batch_id=r["lote_id"],
            file_id=r["archivo_id"],
            hash_sha256=r["hash_sha256"],
            calculated_at=datetime.fromisoformat(r["calculado_en"]),
            verification_status=r["estado_verificacion"],
            filename=r["nombre_archivo"] if "nombre_archivo" in r.keys() else "",  # noqa: SIM118
        )
