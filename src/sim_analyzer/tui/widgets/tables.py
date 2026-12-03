from __future__ import annotations

from rich.table import Table
from rich.text import Text

from sim_analyzer.models import AnalysisReport


def summary_table(report: AnalysisReport) -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="cyan", no_wrap=True)
    table.add_column()
    table.add_row("Reader", report.reader.name if report.reader else "unavailable")
    table.add_row("Protocol", report.card.protocol or "unknown")
    table.add_row("ATR", (report.atr.raw if report.atr else "unavailable")[:64])
    table.add_row("ICCID", report.card.iccid or "not available")
    table.add_row("Lifecycle", report.card.lifecycle or "unknown")
    table.add_row("Memory", f"{report.card.available_memory or '-'} bytes")
    table.add_row("Applications", str(len(report.applications)))
    table.add_row("Readable files", str(sum(1 for item in report.files if item.readable)))
    return table


def status_text(value: str) -> Text:
    colours = {
        "readable": "green",
        "confirmed": "cyan",
        "model_only": "dim",
        "restricted": "yellow",
        "not_found": "red",
        "unknown": "magenta",
    }
    return Text(value, style=colours.get(value, "white"))
