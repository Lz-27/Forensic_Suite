"""CLI ``forensic-cli`` — F0: init, configuración, migraciones y diagnóstico."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from forensic_core import __version__
from forensic_core.config import Profile, Settings, load_settings
from forensic_core.storage.migrations import (
    MigrationError,
    MigrationRunner,
    MigrationStatus,
)

app = typer.Typer(
    name="forensic-cli",
    help="Forensic Suite SOC — automatización headless y administración.",
    no_args_is_help=True,
    add_completion=False,
)
db_app = typer.Typer(help="Migraciones y estado de la base de datos.", no_args_is_help=True)
config_app = typer.Typer(help="Configuración tipada y perfiles.", no_args_is_help=True)
app.add_typer(db_app, name="db")
app.add_typer(config_app, name="config")

console = Console(soft_wrap=True)


def _load(profile: str | None = None) -> Settings:
    try:
        return load_settings(profile)
    except ValueError as exc:
        console.print(f"[red]Configuración inválida:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def _runner(
    settings: Settings,
    *,
    db_path: Path | None = None,
    migrations_dir: Path | None = None,
    backup_dir: Path | None = None,
    no_backup: bool = False,
) -> MigrationRunner:
    candidate: Path | None = migrations_dir or settings.resolved_migrations_dir
    if candidate is not None and not candidate.is_dir():
        candidate = None  # el runner usará la copia empaquetada
    return MigrationRunner(
        db_path or settings.resolved_db_path,
        migrations_dir=candidate,
        backup_dir=backup_dir or settings.resolved_backup_dir,
        backup_before_migration=settings.storage.backup_before_migration and not no_backup,
    )


@app.command()
def version() -> None:
    """Muestra la versión del núcleo y del paquete."""

    console.print(f"Forensic Suite SOC [bold]{__version__}[/bold]")


@app.command()
def init(
    profile: str = typer.Option(
        Profile.DEV.value,
        "--profile",
        "-p",
        help="Perfil: dev, prod o air-gapped.",
    ),
    skip_db: bool = typer.Option(False, "--skip-db", help="No crear/migrar la base de datos."),
) -> None:
    """Inicializa carpetas y base de datos para el perfil indicado."""

    settings = _load(profile)
    settings.ensure_directories()
    console.print(f"Perfil: [cyan]{settings.profile.value}[/cyan]")
    console.print(f"Raíz:   {settings.project_root}")
    console.print(f"BD:     {settings.resolved_db_path}")
    if skip_db:
        console.print("[yellow]Migraciones omitidas (--skip-db).[/yellow]")
        return
    report = _runner(settings).migrate()
    _print_report(report.to_dict())


@app.command()
def doctor(
    profile: str | None = typer.Option(None, "--profile", "-p"),
) -> None:
    """Comprueba configuración, carpetas, SQLite y estado de migraciones."""

    settings = _load(profile)
    settings.ensure_directories()
    checks: list[tuple[str, str, str]] = []
    checks.append(("Configuración", "OK", f"perfil={settings.profile.value}"))
    checks.append(("Raíz", "OK", str(settings.project_root)))
    checks.append(
        (
            "BD",
            "OK" if settings.resolved_db_path.parent.is_dir() else "FAIL",
            str(settings.resolved_db_path),
        )
    )

    db_ok = True
    if settings.resolved_db_path.exists():
        conn = sqlite3.connect(str(settings.resolved_db_path))
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            db_ok = bool(row and str(row[0]).lower() == "ok")
        except sqlite3.Error:
            db_ok = False
        finally:
            conn.close()
    checks.append(("Integridad SQLite", "OK" if db_ok else "FAIL", settings.resolved_db_path.name))

    try:
        status = _runner(settings).status()
        checks.append(
            (
                "Migraciones",
                "OK" if status.is_up_to_date else "PENDING",
                f"{len(status.applied)} aplicadas / {len(status.pending)} pendientes",
            )
        )
    except MigrationError as exc:
        checks.append(("Migraciones", "FAIL", str(exc)))

    table = Table(title=f"forensic-cli doctor — {__version__}")
    table.add_column("Comprobación")
    table.add_column("Estado")
    table.add_column("Detalle")
    for name, state, detail in checks:
        color = "green" if state == "OK" else "yellow" if state == "PENDING" else "red"
        table.add_row(name, f"[{color}]{state}[/{color}]", detail)
    console.print(table)


@config_app.command("show")
def config_show(
    profile: str | None = typer.Option(None, "--profile", "-p"),
    as_json: bool = typer.Option(True, "--json/--no-json", help="Salida JSON."),
) -> None:
    """Muestra la configuración efectiva y las rutas resueltas."""

    settings = _load(profile)
    data = settings.public_dict()
    if as_json:
        console.print(json.dumps(data, indent=2, ensure_ascii=False), markup=False)
        return
    for section, values in data.items():
        if isinstance(values, dict):
            console.print(f"[bold]{section}[/bold]")
            for key, value in values.items():
                console.print(f"  {key}: {value}")
        else:
            console.print(f"[bold]{section}[/bold]: {values}")


@db_app.command("status")
def db_status(
    db: Path | None = typer.Option(None, "--db", help="Ruta de la base de datos."),
    migrations_dir: Path | None = typer.Option(None, "--migrations-dir"),
    profile: str | None = typer.Option(None, "--profile", "-p"),
    as_json: bool = typer.Option(False, "--json", help="Salida JSON."),
) -> None:
    """Muestra migraciones aplicadas, pendientes y drift de checksum."""

    settings = _load(profile)
    try:
        status = _runner(settings, db_path=db, migrations_dir=migrations_dir).status()
    except MigrationError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if as_json:
        console.print(json.dumps(status.to_dict(), indent=2, ensure_ascii=False), markup=False)
    else:
        _print_status(status)
    if status.checksum_errors:
        raise typer.Exit(code=1)


@db_app.command("migrate")
def db_migrate(
    db: Path | None = typer.Option(None, "--db", help="Ruta de la base de datos."),
    migrations_dir: Path | None = typer.Option(None, "--migrations-dir"),
    backup_dir: Path | None = typer.Option(None, "--backup-dir"),
    profile: str | None = typer.Option(None, "--profile", "-p"),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Ejecuta sobre una copia temporal y no toca la base original.",
    ),
    no_backup: bool = typer.Option(False, "--no-backup", help="Omite el backup previo."),
    as_json: bool = typer.Option(False, "--json", help="Salida JSON."),
) -> None:
    """Aplica migraciones aditivas con backup e ``integrity_check``."""

    settings = _load(profile)
    try:
        report = _runner(
            settings,
            db_path=db,
            migrations_dir=migrations_dir,
            backup_dir=backup_dir,
            no_backup=no_backup,
        ).migrate(dry_run=dry_run)
    except MigrationError as exc:
        console.print(f"[red]Migración abortada:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    payload = report.to_dict()
    if as_json:
        console.print(json.dumps(payload, indent=2, ensure_ascii=False), markup=False)
        return
    _print_report(payload)


def _print_status(status: MigrationStatus) -> None:
    if status.is_up_to_date:
        console.print("[green]Base de datos al día.[/green]")
    table = Table(title="Migraciones")
    table.add_column("Versión", justify="right")
    table.add_column("Estado")
    table.add_column("Descripción")
    table.add_column("Checksum")
    for applied in status.applied:
        table.add_row(
            f"{applied.version:04d}",
            "[green]aplicada[/green]",
            applied.description,
            applied.checksum[:12],
        )
    for pending in status.pending:
        table.add_row(
            f"{pending.version:04d}",
            "[yellow]pendiente[/yellow]",
            pending.description,
            pending.checksum[:12],
        )
    for error in status.checksum_errors:
        table.add_row(
            f"{error.version:04d}",
            "[red]checksum alterado[/red]",
            error.description,
            f"{error.expected[:8]} → {error.actual[:8]}",
        )
    console.print(table)


def _print_report(payload: dict[str, Any]) -> None:
    mode = "SIMULACIÓN (dry-run)" if payload["dry_run"] else "MIGRACIÓN"
    console.print(f"[bold]{mode}[/bold] sobre {payload['db_path']}")
    console.print(
        f"Pendientes antes: {len(payload['pending_before'])} · "
        f"Aplicadas: {len(payload['applied'])} · "
        f"Integridad: {'OK' if payload['integrity_ok'] else 'FAIL'} · "
        f"{payload['duration_ms']} ms"
    )
    if payload.get("backup_path"):
        console.print(f"Backup: {payload['backup_path']}")
    if not payload["applied"]:
        console.print("[green]No había migraciones pendientes.[/green]")
        return
    table = Table()
    table.add_column("Versión", justify="right")
    table.add_column("Descripción")
    table.add_column("Duración", justify="right")
    for item in payload["applied"]:
        table.add_row(
            f"{item['version']:04d}",
            item["description"],
            f"{item['duration_ms']} ms",
        )
    console.print(table)


if __name__ == "__main__":  # pragma: no cover
    app()
