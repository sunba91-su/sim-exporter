from __future__ import annotations

import json
import logging
import os
import platform
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import BaseModel, ValidationError
from rich.console import Console
from rich.table import Table

from sim_analyzer import REPORT_SCHEMA_VERSION, __version__
from sim_analyzer.applications.analyzer import CardAnalyzer
from sim_analyzer.config import AppConfig
from sim_analyzer.core.atr import parse_atr
from sim_analyzer.core.backend import PcscBackend
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.raw_apdu import (
    is_read_only_apdu,
    parse_raw_apdu,
    sanitize_raw_apdu,
    sanitize_raw_response,
)
from sim_analyzer.core.write_authorization import (
    WRITE_CONFIRMATION_PHRASE,
    WriteAuthorization,
)
from sim_analyzer.doctor import run_doctor
from sim_analyzer.exceptions import ConfigError, SCAError
from sim_analyzer.exporters.base import export_report
from sim_analyzer.exporters.compare import compare_reports
from sim_analyzer.filesystem.browser import build_tree
from sim_analyzer.filesystem.discovery import discover_applications
from sim_analyzer.models import AnalysisReport, ReaderInfo
from sim_analyzer.security.redaction import Redactor

app = typer.Typer(
    name="sca",
    help="SIM Card Analyzer: read-only, offline-first UICC inspection.",
    no_args_is_help=False,
    invoke_without_command=True,
    rich_markup_mode="rich",
)
readers_app = typer.Typer(help="Inspect PC/SC readers.")
card_app = typer.Typer(help="Inspect the active card.")
applications_app = typer.Typer(help="Discover card applications.")
filesystem_app = typer.Typer(help="Browse the UICC filesystem.")
network_app = typer.Typer(help="Analyze PLMN and operator data.")
services_app = typer.Typer(help="Decode service tables.")
security_app = typer.Typer(help="Display security metadata.")
report_app = typer.Typer(help="Generate and compare reports.")
apdu_app = typer.Typer(help="Guarded raw APDU sender.")
for name, sub in (
    ("readers", readers_app),
    ("card", card_app),
    ("applications", applications_app),
    ("filesystem", filesystem_app),
    ("network", network_app),
    ("services", services_app),
    ("security", security_app),
    ("report", report_app),
    ("apdu", apdu_app),
):
    app.add_typer(sub, name=name)

console = Console()
VALID_FORMATS = {"rich", "json", "csv", "markdown", "md", "html"}
FormatOption = Annotated[
    str | None,
    typer.Option(
        "--format",
        "-f",
        help="Output format: rich or json; report generate also supports csv, markdown, html.",
    ),
]


@contextmanager
def _session(config: AppConfig) -> Iterator[CardSession]:
    backend = build_backend(config)
    session = CardSession(backend, config)
    session.connect()
    try:
        yield session
    finally:
        session.disconnect()


def build_backend(config: AppConfig):  # type: ignore[no-untyped-def]
    if os.environ.get("SCA_BACKEND", "").lower() in {"mock", "demo", "1"}:
        from sim_analyzer.testing.mock_backend import MockCardBackend

        return MockCardBackend()
    return PcscBackend()


def _config(ctx: typer.Context) -> AppConfig:
    if isinstance(ctx.obj, AppConfig):
        return ctx.obj
    return AppConfig()


def _fmt(
    ctx: typer.Context,
    local: str | None = None,
    *,
    allowed: tuple[str, ...] = ("rich", "json"),
) -> str:
    value = (local or _config(ctx).output_format).lower()
    if value == "md":
        value = "markdown"
    if value not in allowed:
        console.print(
            f"[bold red]Error:[/bold red] Unsupported format {value!r} for this command; "
            f"choose {', '.join(allowed)}"
        )
        raise typer.Exit(2)
    return value


def _jsonable(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if is_dataclass(value) and not isinstance(value, type):
        return _jsonable(asdict(value))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _emit(payload: Any) -> None:
    typer.echo(json.dumps(_jsonable(payload), indent=2, ensure_ascii=False))


def _handle_error(exc: SCAError, fmt: str) -> None:
    if fmt == "json":
        typer.echo(json.dumps(exc.to_dict(), indent=2))
    else:
        console.print(f"[bold red]Error:[/bold red] {exc.message}")
        if exc.hint:
            console.print(f"[dim]{exc.hint}[/dim]")
    raise typer.Exit(exc.exit_code)


def _analyze(config: AppConfig, progress: Any = None) -> AnalysisReport:
    with _session(config) as session:
        return CardAnalyzer(session, config).analyze(progress=progress)


def _sanitized(report: AnalysisReport, config: AppConfig) -> AnalysisReport:
    return Redactor(redact=config.redact).redact_report(report)


def _reader_table(readers: list[ReaderInfo]) -> Table:
    table = Table(title="PC/SC Readers")
    table.add_column("Index", justify="right")
    table.add_column("Name")
    table.add_column("Protocol")
    table.add_column("Card")
    table.add_column("USB")
    for reader in readers:
        table.add_row(
            str(reader.index),
            reader.name,
            reader.protocol or "-",
            "present" if reader.card_present else "absent",
            f"{reader.usb_vid or '-'}:{reader.usb_pid or '-'}",
        )
    return table


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    reader: Annotated[str | None, typer.Option("--reader", help="Reader name or index.")] = None,
    protocol: Annotated[str, typer.Option("--protocol", help="T=0, T=1, or auto.")] = "auto",
    timeout: Annotated[int, typer.Option("--timeout", help="APDU timeout in milliseconds.")] = 10_000,
    verbose: Annotated[int, typer.Option("--verbose", "-v", count=True)] = 0,
    debug: Annotated[bool, typer.Option("--debug", help="Enable debug logging.")] = False,
    redact: Annotated[
        bool, typer.Option("--redact/--no-redact", help="Redact public identifiers.")
    ] = True,
    offline: Annotated[bool, typer.Option("--offline/--no-offline")] = True,
    reset_card: Annotated[
        bool,
        typer.Option(
            "--reset-card/--no-reset-card",
            help="Actively reset the card on connect (default: leave card state untouched).",
        ),
    ] = False,
    fmt: Annotated[
        str | None,
        typer.Option("--format", "-f", help="Global output format."),
    ] = None,
) -> None:
    if fmt is not None and fmt.lower() not in VALID_FORMATS:
        _handle_error(ConfigError(f"Unsupported format {fmt!r}"), "rich")
    if fmt is not None and fmt.lower() == "md":
        fmt = "markdown"
    if not offline:
        _handle_error(ConfigError("SCA is offline-only; --no-offline is not supported"), "rich")
    global_format = fmt.lower() if fmt else "rich"
    try:
        config = AppConfig(
            reader=reader,
            protocol=protocol,
            timeout_ms=timeout,
            verbose=verbose,
            debug=debug,
            redact=redact,
            offline=True,
            reset_card=reset_card,
            output_format=global_format,  # type: ignore[arg-type]
        )
    except (ValidationError, ValueError) as exc:
        _handle_error(ConfigError(str(exc)), "rich")
    logging.basicConfig(
        level=logging.DEBUG if debug else (logging.INFO if verbose else logging.WARNING),
        format="%(levelname)s %(name)s: %(message)s",
    )
    ctx.obj = config
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


@app.command("tui")
def tui(ctx: typer.Context) -> None:
    """Launch the interactive Textual interface."""
    from sim_analyzer.tui.app import SCAApp

    SCAApp(_config(ctx)).run()


@app.command("doctor")
def doctor(ctx: typer.Context, format: FormatOption = None) -> None:
    """Check Python, PC/SC, reader, card, protocol, and ATR health."""
    fmt = _fmt(ctx, format)
    config = _config(ctx)
    try:
        report = run_doctor(build_backend(config), config)
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit(report)
    else:
        table = Table(title="SIM Card Analyzer Doctor")
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail")
        for check in report.checks:
            colour = {"ok": "green", "warn": "yellow", "error": "red"}.get(check.status, "white")
            table.add_row(check.name, f"[{colour}]{check.status}[/{colour}]", check.detail)
        console.print(table)
        console.print(f"Healthy: [bold {'green' if report.healthy else 'red'}]{report.healthy}[/]")
    if not report.healthy:
        raise typer.Exit(3)


@readers_app.command("list")
def readers_list(ctx: typer.Context, format: FormatOption = None) -> None:
    """List PC/SC readers and card presence."""
    fmt = _fmt(ctx, format)
    backend = build_backend(_config(ctx))
    try:
        readers = backend.list_readers()
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit({"readers": readers})
    else:
        console.print(_reader_table(readers))


@card_app.command("atr")
def card_atr(ctx: typer.Context, format: FormatOption = None) -> None:
    """Connect to the card and decode its ATR."""
    fmt = _fmt(ctx, format)
    try:
        with _session(_config(ctx)) as session:
            atr = parse_atr(session.atr)
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit({"atr": atr})
    else:
        console.print(f"[bold]ATR:[/bold] {atr.raw}")
        console.print(f"Protocol: {atr.protocol}")
        console.print(f"Convention: {atr.convention}")
        console.print(f"Historical: {atr.historical_bytes}")
        console.print(f"TCK: {atr.tck or 'not present'} (valid: {atr.checksum_valid})")
        for warning in atr.warnings:
            console.print(f"[yellow]Warning:[/yellow] {warning}")


@card_app.command("info")
def card_info(ctx: typer.Context, format: FormatOption = None) -> None:
    """Run the complete read-only analysis."""
    fmt = _fmt(ctx, format)
    config = _config(ctx)
    try:
        report = _sanitized(_analyze(config), config)
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit(report)
    else:
        table = Table(title="Card Information")
        table.add_column("Field")
        table.add_column("Value")
        table.add_row("Reader", report.reader.name if report.reader else "-")
        table.add_row("Protocol", report.card.protocol or "-")
        table.add_row("ICCID", report.card.iccid or "-")
        table.add_row("Lifecycle", report.card.lifecycle or "-")
        table.add_row("Available memory", f"{report.card.available_memory or '-'} bytes")
        table.add_row("Applications", str(report.card.applications_count))
        console.print(table)


@applications_app.command("list")
def applications_list(ctx: typer.Context, format: FormatOption = None) -> None:
    """List applications discovered via EF.DIR and known AIDs."""
    fmt = _fmt(ctx, format)
    try:
        with _session(_config(ctx)) as session:
            applications = discover_applications(session)
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit({"applications": applications})
    else:
        table = Table(title="Applications")
        table.add_column("Name")
        table.add_column("AID")
        table.add_column("Kind")
        table.add_column("Source")
        for application in applications:
            table.add_row(
                application.name,
                application.aid or "-",
                application.kind.value,
                application.source,
            )
        console.print(table)


@filesystem_app.command("scan")
def filesystem_scan(ctx: typer.Context, format: FormatOption = None) -> None:
    """Scan allowlisted public files and report verified status."""
    fmt = _fmt(ctx, format)
    config = _config(ctx)
    try:
        report = _analyze(config)
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    files = [Redactor(redact=config.redact).redact_entry(entry) for entry in report.files]
    if fmt == "json":
        _emit(
            {
                "files": files,
                "summary": report.metadata.get("file_status_counts", {}),
            }
        )
    else:
        table = Table(title="Verified File Inventory")
        table.add_column("Path")
        table.add_column("FID")
        table.add_column("Status")
        table.add_column("Size")
        table.add_column("Decoded")
        for entry in files:
            table.add_row(
                entry.path,
                entry.fid,
                entry.status.value,
                str(entry.size if entry.size is not None else "-"),
                str(entry.decoded)[:60],
            )
        console.print(table)


@filesystem_app.command("tree")
def filesystem_tree(ctx: typer.Context, format: FormatOption = None) -> None:
    """Display the verified filesystem as a tree."""
    fmt = _fmt(ctx, format)
    config = _config(ctx)
    try:
        report = _analyze(config)
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    entries = [Redactor(redact=config.redact).redact_entry(entry) for entry in report.files]
    tree = build_tree(entries)
    if fmt == "json":
        _emit({"tree": tree})
    else:
        for node in tree:
            console.print(f"[bold cyan]{node.name}[/]")
            for child in node.children:
                console.print(f"  └── {child.name}")


@network_app.command("analyze")
def network_analyze(ctx: typer.Context, format: FormatOption = None) -> None:
    """Decode PLMN, PNN, OPL, SPDI, and access-technology data."""
    fmt = _fmt(ctx, format)
    try:
        report = _analyze(_config(ctx))
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit({"network": report.network})
    else:
        network = report.network
        console.print(f"[bold]SPN:[/bold] {network.spn or '-'}")
        for pnn in network.pnn:
            console.print(f"PNN {pnn.record}: {pnn.text}")
        for opl in network.opl:
            console.print(
                f"OPL {opl.record}: {opl.plmn} LAC {opl.lac_min}-{opl.lac_max} -> {opl.network_name}"
            )
        if network.spdi:
            console.print("SPDI: " + ", ".join(item.plmn for item in network.spdi))


def _service_output(ctx: typer.Context, format: str | None, which: str) -> None:
    fmt = _fmt(ctx, format)
    try:
        report = _analyze(_config(ctx))
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    table = report.services.get(which)
    if fmt == "json":
        _emit({"service_table": table})
        return
    if table is None:
        console.print(f"[yellow]{which} table is not present or readable.[/yellow]")
        return
    rich_table = Table(title=table.name)
    rich_table.add_column("No.", justify="right")
    rich_table.add_column("Service")
    rich_table.add_column("Available")
    rich_table.add_column("Enabled")
    for service in table.entries:
        if not (service.available or service.enabled):
            continue
        rich_table.add_row(
            str(service.number),
            service.name,
            "yes" if service.available else "no",
            "-" if service.enabled is None else ("yes" if service.enabled else "no"),
        )
    console.print(rich_table)


@services_app.command("usim")
def services_usim(ctx: typer.Context, format: FormatOption = None) -> None:
    """Decode the USIM service table."""
    _service_output(ctx, format, "UST")


@services_app.command("isim")
def services_isim(ctx: typer.Context, format: FormatOption = None) -> None:
    """Decode the ISIM service table."""
    _service_output(ctx, format, "IST")


@security_app.command("metadata")
def security_metadata(ctx: typer.Context, format: FormatOption = None) -> None:
    """Display read-only access and lifecycle metadata."""
    fmt = _fmt(ctx, format)
    try:
        report = _analyze(_config(ctx))
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    if fmt == "json":
        _emit({"security": report.security})
    else:
        table = Table(title="Security Metadata")
        table.add_column("File")
        table.add_column("Lifecycle")
        table.add_column("Compact")
        table.add_column("Notes")
        for item in report.security:
            table.add_row(
                item.file,
                item.lifecycle or "-",
                item.compact_security or "-",
                "; ".join(item.notes)[:80],
            )
        console.print(table)


@report_app.command("generate")
def report_generate(
    ctx: typer.Context,
    format: FormatOption = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Destination report path.")
    ] = None,
    stdout: Annotated[bool, typer.Option("--stdout", help="Print report to stdout.")] = False,
) -> None:
    """Generate a sanitized local report."""
    requested = _fmt(
        ctx,
        format,
        allowed=("rich", "json", "csv", "markdown", "html"),
    )
    config = _config(ctx)
    export_format = "markdown" if requested == "rich" else requested
    if export_format not in {"json", "csv", "markdown", "html"}:
        _handle_error(ConfigError(f"{requested} is not an export format"), requested)
        return
    try:
        report = _analyze(config)
    except SCAError as exc:
        _handle_error(exc, requested)
        return
    if stdout:
        path = export_report(report, export_format, None, redact=config.redact)
    else:
        if output is None:
            extension = {"json": "json", "csv": "csv", "markdown": "md", "html": "html"}[
                export_format
            ]
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            output = Path(config.report_dir) / f"sca-{stamp}.{extension}"
        path = export_report(report, export_format, output, redact=config.redact)
    if requested == "json" and not stdout:
        _emit({"written": str(path), "format": export_format, "redacted": config.redact})
    else:
        console.print(str(path))


@report_app.command("compare")
def report_compare(
    ctx: typer.Context,
    left: Path,
    right: Path,
    format: FormatOption = None,
) -> None:
    """Compare two previously generated JSON reports."""
    fmt = _fmt(ctx, format)
    try:
        left_report = AnalysisReport.model_validate_json(left.read_text(encoding="utf-8"))
        right_report = AnalysisReport.model_validate_json(right.read_text(encoding="utf-8"))
    except (OSError, ValidationError) as exc:
        _handle_error(ConfigError(f"Cannot load reports: {exc}"), fmt)
        return
    diff = compare_reports(left_report, right_report)
    if fmt == "json":
        _emit(diff)
    else:
        console.print(f"Identical: {diff.identical}")
        if diff.added_files:
            console.print("Added files: " + ", ".join(diff.added_files))
        if diff.removed_files:
            console.print("Removed files: " + ", ".join(diff.removed_files))
        for file_change in diff.changed_files:
            console.print(
                f"Changed: {file_change.path} ({', '.join(file_change.changed_fields)})"
            )
        for network_change in diff.network_changes:
            console.print(f"Network: {network_change}")
        for service_change in diff.service_changes:
            console.print(f"Service: {service_change}")


@apdu_app.command("send")
def apdu_send(
    ctx: typer.Context,
    raw: Annotated[str, typer.Argument(help="Raw APDU hex, e.g. 00B0000000")],
    enable_writes: Annotated[
        bool,
        typer.Option("--enable-writes", help="Explicitly permit write-class APDUs."),
    ] = False,
    confirm_write: Annotated[
        str | None,
        typer.Option(
            "--confirm-write",
            help=f'Write confirmation phrase: "{WRITE_CONFIRMATION_PHRASE}"',
        ),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option("--yes", help="Non-interactive confirmation for write-class APDUs."),
    ] = False,
    follow: Annotated[
        bool,
        typer.Option("--follow", help="Follow 61XX with GET RESPONSE."),
    ] = False,
    format: FormatOption = None,
) -> None:
    """Send one raw APDU. Write-class commands are disabled by default."""
    fmt = _fmt(ctx, format)
    config = _config(ctx)
    try:
        apdu = parse_raw_apdu(raw)
    except SCAError as exc:
        _handle_error(ConfigError(f"Malformed APDU: {exc}"), fmt)
        return
    write_class = not is_read_only_apdu(apdu)
    authorization: WriteAuthorization | None = None
    if write_class:
        if not enable_writes:
            _handle_error(
                ConfigError(
                    "Write-class APDU blocked: pass --enable-writes",
                    hint="Both --enable-writes and SCA_ENABLE_WRITES=1 are required.",
                ),
                fmt,
            )
            return
        if os.environ.get("SCA_ENABLE_WRITES") != "1":
            _handle_error(
                ConfigError(
                    "Write-class APDU blocked: SCA_ENABLE_WRITES=1 is not set",
                    hint="Set SCA_ENABLE_WRITES=1 in the environment for this command.",
                ),
                fmt,
            )
            return
        if confirm_write != WRITE_CONFIRMATION_PHRASE:
            _handle_error(
                ConfigError(
                    "Write-class APDU blocked: confirmation phrase is missing or incorrect",
                    hint=f'Use --confirm-write "{WRITE_CONFIRMATION_PHRASE}"',
                ),
                fmt,
            )
            return
        operator_confirmed = yes
        if not yes:
            if not sys.stdin.isatty():
                _handle_error(
                    ConfigError(
                        "Write-class APDU requires an interactive TTY confirmation or --yes"
                    ),
                    fmt,
                )
                return
            typed = typer.prompt(f'Type "{WRITE_CONFIRMATION_PHRASE}" to continue')
            operator_confirmed = typed == WRITE_CONFIRMATION_PHRASE
        authorization = WriteAuthorization(
            enabled=True,
            phrase=confirm_write,
            operator_confirmed=operator_confirmed,
            source="cli",
        )
        if not authorization.authorized:
            _handle_error(
                ConfigError("Write authorization is incomplete; no APDU was sent"),
                fmt,
            )
            return
    try:
        with _session(config) as session:
            response = session.transmit_raw_authorized(
                apdu,
                authorization,
                follow=follow,
            )
            elapsed = session.apdu_log[-1].elapsed_ms if session.apdu_log else 0.0
    except SCAError as exc:
        _handle_error(exc, fmt)
        return
    payload = {
        "apdu": sanitize_raw_apdu(apdu),
        "write_class": write_class,
        "response": sanitize_raw_response(apdu, response.hex()),
        "status_word": response.sw_hex,
        "status_meaning": response.info.meaning,
        "elapsed_ms": elapsed,
    }
    if fmt == "json":
        _emit(payload)
    else:
        console.print(f"[bold]APDU:[/bold] {payload['apdu']}")
        console.print(f"[bold]Type:[/bold] {'WRITE' if write_class else 'read-only'}")
        console.print(f"[bold]Response:[/bold] {payload['response'] or '(empty)'}")
        console.print(f"[bold]SW:[/bold] {response.sw_hex} — {response.info.meaning}")
        console.print(f"[bold]Time:[/bold] {elapsed:.3f} ms")


@app.command("version")
def version(ctx: typer.Context, format: FormatOption = None) -> None:
    """Print version and schema information."""
    fmt = _fmt(ctx, format)
    payload = {
        "name": "sim-card-analyzer",
        "version": __version__,
        "python": platform.python_version(),
        "schema_version": REPORT_SCHEMA_VERSION,
    }
    if fmt == "json":
        _emit(payload)
    else:
        console.print(
            f"SIM Card Analyzer {__version__} · Python {payload['python']} · {REPORT_SCHEMA_VERSION}"
        )


if __name__ == "__main__":
    app()
