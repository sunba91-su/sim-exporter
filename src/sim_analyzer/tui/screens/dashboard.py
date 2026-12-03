from __future__ import annotations

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sim_analyzer.models import AnalysisReport
from sim_analyzer.tui.screens.common import ReportPane
from sim_analyzer.tui.widgets.tables import status_text, summary_table


class DashboardPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="dashboard")
        self.update(
            Panel(
                Text("Scanning card…", style="cyan"),
                title="SIM Card Analyzer",
                border_style="#38bdf8",
            )
        )

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        readable = sum(1 for entry in report.files if entry.readable)
        restricted = sum(1 for entry in report.files if entry.status.value == "restricted")
        warning_text = Text(
            f"{len(report.warnings)} warnings · {len(report.errors)} errors · "
            f"{readable} readable · {restricted} restricted"
        )
        body = Group(
            Panel(summary_table(report), title="Card Snapshot", border_style="#38bdf8"),
            Panel(
                warning_text,
                title="Health",
                border_style="green" if not report.errors else "yellow",
            ),
            Panel(
                Text(
                    "F1 Help · F3 Filesystem · F4 Network · F5 Refresh · F7 APDU · F8 Export",
                    style="dim",
                ),
                title="Quick Keys",
                border_style="#243442",
            ),
        )
        self.update(body)


class ReaderPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="readers")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        table = Table(title="Reader Management", expand=True)
        table.add_column("Index", justify="right")
        table.add_column("Name")
        table.add_column("Protocol")
        table.add_column("Card")
        table.add_column("USB")
        table.add_column("ATR")
        for reader in self.readers:
            table.add_row(
                str(reader.index),
                reader.name,
                reader.protocol or "-",
                "present" if reader.card_present else "absent",
                f"{reader.usb_vid or '-'}:{reader.usb_pid or '-'}",
                (reader.atr or "-")[:28],
            )
        self.update(table)


class CardPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="card")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        body = Group(
            Panel(summary_table(report), title="Card Information", border_style="#38bdf8"),
            Panel(
                Text(
                    "\n".join(
                        f"• {warning.category}: {warning.message}" for warning in report.warnings
                    )
                    or "No card warnings.",
                    style="yellow",
                ),
                title="Warnings",
            ),
        )
        self.update(body)


class AtrPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="atr")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        atr = report.atr
        if atr is None:
            self.update("ATR unavailable")
            return
        table = Table.grid(padding=(0, 2))
        table.add_column(style="cyan", no_wrap=True)
        table.add_column()
        table.add_row("Raw", atr.raw)
        table.add_row("Convention", atr.convention)
        table.add_row("Protocol", atr.protocol)
        table.add_row("Interface bytes", ", ".join(atr.interface_bytes) or "-")
        table.add_row("Historical bytes", atr.historical_bytes or "-")
        table.add_row("TCK", f"{atr.tck or '-'} (valid: {atr.checksum_valid})")
        table.add_row("Fi / Di", f"{atr.fi} / {atr.di}")
        table.add_row("Clock", f"{atr.clock_hz or '-'} Hz")
        table.add_row("Bit rate", f"{atr.bit_rate or '-'} bps")
        warnings = Text("\n".join(f"• {item}" for item in atr.warnings) or "No warnings.", style="dim")
        self.update(Group(Panel(table, title="ATR Analyzer"), Panel(warnings, title="Parser Notes")))


class ApplicationsPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="applications")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        table = Table(title="Application Browser", expand=True)
        table.add_column("Name")
        table.add_column("AID", overflow="fold")
        table.add_column("Kind")
        table.add_column("Lifecycle")
        table.add_column("Source")
        for application in report.applications:
            table.add_row(
                application.name,
                application.aid or "-",
                application.kind.value,
                application.lifecycle or "-",
                application.source,
            )
        self.update(table)
