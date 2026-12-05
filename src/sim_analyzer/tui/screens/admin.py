from __future__ import annotations

import contextlib

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Static

from sim_analyzer.models import AnalysisReport
from sim_analyzer.tui.screens.common import ReportPane


class DiagnosticsPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="diagnostics")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        checks = getattr(self.doctor, "checks", []) if self.doctor is not None else []
        table = Table(title="Diagnostics", expand=True)
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail")
        for check in checks:
            table.add_row(check.name, check.status, check.detail)
        errors = "\n".join(f"• {item.message}" for item in report.errors) or "No analysis errors."
        warnings = "\n".join(f"• {item.message}" for item in report.warnings) or "No warnings."
        self.update(
            Group(
                table,
                Panel(Text(errors, style="red"), title="Errors"),
                Panel(Text(warnings, style="yellow"), title="Warnings"),
            )
        )


class ReportsPane(Vertical):
    def __init__(self) -> None:
        super().__init__(id="reports", classes="report-pane")
        self.report: AnalysisReport | None = None

    def compose(self):  # type: ignore[no-untyped-def]
        yield Static("Generate a local, sanitized report. Nothing leaves this machine.", id="report-help")
        yield Input(value="reports", placeholder="Output directory", id="report-dir")
        with Horizontal(id="report-buttons"):
            yield Button("JSON", id="export-json", variant="primary")
            yield Button("Markdown", id="export-markdown")
            yield Button("CSV", id="export-csv")
            yield Button("HTML", id="export-html")
        yield Static("No report generated in this session.", id="report-status")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        self.report = report
        with contextlib.suppress(Exception):
            self.query_one("#report-help", Static).update(
                f"Snapshot ready: {len(report.files)} files, {len(report.applications)} applications, "
                f"{len(report.apdu_log)} APDUs. Redaction: {report.redacted}."
            )

    def clear_content(self) -> None:
        self.report = None
        with contextlib.suppress(Exception):
            self.query_one("#report-status", Static).update("No current snapshot.")
            self.query_one("#report-help", Static).update("No current snapshot. Press F5 to scan.")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if not event.button.id or not event.button.id.startswith("export-"):
            return
        fmt = event.button.id.removeprefix("export-")
        directory = self.query_one("#report-dir", Input).value or "reports"
        export = getattr(self.app, "export_report", None)
        if export is not None:
            export(fmt, directory)
        self.query_one("#report-status", Static).update(f"Queued {fmt} export to {directory}…")


class SettingsPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="settings")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        config = getattr(self.app, "config", None)
        table = Table(title="Settings", expand=True)
        table.add_column("Key")
        table.add_column("Value")
        if config is not None:
            for key, value in config.model_dump().items():
                table.add_row(key, str(value))
        self.update(
            Group(
                table,
                Panel(
                    Text(
                        "Normal analysis is read-only. Filesystem Explorer CRUD and the "
                        "APDU Monitor raw sender are separately gated destructive paths.",
                        style="yellow",
                    )
                ),
            )
        )


class AboutPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="about")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        text = Text()
        text.append("SIM Card Analyzer\n\n", style="bold #38bdf8")
        text.append(
            "Read-only, offline-first UICC analysis built on PC/SC and PySCard.\n"
            "Standards: ISO/IEC 7816, ETSI TS 102 221/222, 3GPP TS 31.102/31.103/31.111.\n\n",
        )
        text.append("Identity model\n", style="bold")
        text.append(
            "• ICCID identifies the UICC. IMSI identifies the subscriber in the network.\n"
            "• IMEI/IMEISV identify the mobile equipment, not the SIM card.\n"
            "• MSISDN is a dialable subscriber number, not a card serial number.\n"
            "• USIM/ISIM are applications on a UICC; UICC is the physical card platform.\n"
            "• The modem/ME and the core network determine registration and radio state.\n"
            "• Equipment-pairing metadata does not supply the IMEI transmitted by the ME.\n\n"
        )
        text.append("Safety\n", style="bold")
        text.append(
            "Normal analysis is read-only. Registry CRUD and the APDU Monitor can mutate a card\n"
            "only after environment + phrase + ADM/modal confirmation. No PIN/ADM guessing,\n"
            "automatic retries, or automatic rollback exists. Public IDs are redacted by default.\n\n",
        )
        text.append("Shortcuts\n", style="bold")
        text.append(
            "F1 Help · F2 Dashboard · F3 Filesystem · F4 Network · F5 Refresh\n"
            "F6 Services · F7 APDU Monitor · F8 Export · Ctrl+Q Quit"
        )
        self.update(Panel(text, title="About and Documentation", border_style="#38bdf8"))
