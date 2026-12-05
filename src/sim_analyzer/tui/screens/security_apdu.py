from __future__ import annotations

from typing import Any

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Static

from sim_analyzer.core.raw_apdu import is_read_only_apdu, parse_raw_apdu, sanitize_raw_apdu
from sim_analyzer.exceptions import SCAError
from sim_analyzer.models import AnalysisReport
from sim_analyzer.tui.screens.common import ReportPane


class SecurityPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="security")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        table = Table(title="Security Metadata", expand=True)
        table.add_column("File")
        table.add_column("Lifecycle")
        table.add_column("Compact")
        table.add_column("Read")
        table.add_column("Update")
        table.add_column("Admin")
        table.add_column("Notes")
        for item in report.security:
            table.add_row(
                item.file,
                item.lifecycle or "-",
                item.compact_security or "-",
                "not inferred" if item.read_allowed is None else str(item.read_allowed),
                "not inferred" if item.update_allowed is None else str(item.update_allowed),
                "not inferred" if item.administrative_allowed is None else str(item.administrative_allowed),
                "; ".join(item.notes),
            )
        self.update(
            Group(
                table,
                Panel(
                    Text(
                        "A successful READ never grants or proves UPDATE/administrative rights.",
                        style="yellow",
                    )
                ),
            )
        )


class ApduPane(Vertical):
    def __init__(self) -> None:
        super().__init__(id="apdu", classes="report-pane")
        self.report: AnalysisReport | None = None
        self.last_result: dict[str, Any] | None = None

    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="Raw APDU hex, e.g. 00B0000000",
            id="raw-apdu",
        )
        with Horizontal(id="apdu-actions"):
            yield Button("Send one APDU", id="send-apdu", variant="primary")
        yield Static("No raw APDU sent in this session.", id="apdu-status")
        yield Static("", id="apdu-log")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        self.report = report
        table = Table(title="APDU Monitor (sanitized)", expand=True)
        table.add_column("#", justify="right")
        table.add_column("Command", overflow="fold")
        table.add_column("SW")
        table.add_column("Meaning")
        table.add_column("ms", justify="right")
        table.add_column("Type")
        table.add_column("Response", overflow="fold")
        for entry in report.apdu_log[-200:]:
            table.add_row(
                str(entry.sequence),
                entry.command,
                entry.status_word,
                entry.status_meaning,
                f"{entry.elapsed_ms:.3f}",
                "WRITE" if entry.write_class else "read",
                entry.response,
            )
        self.query_one("#apdu-log", Static).update(
            Group(
                Panel(
                    Text(
                        f"{len(report.apdu_log)} APDUs · read-only by default · "
                        "raw writes require a separate explicit gate"
                    )
                ),
                table,
            )
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "send-apdu":
            return
        raw = self.query_one("#raw-apdu", Input).value.strip()
        if not raw:
            self.query_one("#apdu-status", Static).update("Enter an APDU first.")
            return
        sender = getattr(self.app, "request_raw_apdu", None)
        if sender is None:
            self.query_one("#apdu-status", Static).update("Raw APDU sender unavailable.")
            return
        sender(raw, self)

    @staticmethod
    def _request_allowed(raw: str) -> bool:
        try:
            return is_read_only_apdu(parse_raw_apdu(raw))
        except SCAError:
            return False

    @staticmethod
    def _sanitized(raw: str) -> str:
        try:
            return sanitize_raw_apdu(parse_raw_apdu(raw))
        except SCAError:
            return raw

    def clear_content(self) -> None:
        self.query_one("#apdu-log", Static).update("")
        self.query_one("#apdu-status", Static).update("No current snapshot.")

    def show_status(self, message: str) -> None:
        self.query_one("#apdu-status", Static).update(message)

    def show_result(self, result: dict[str, Any]) -> None:
        self.last_result = result
        self.query_one("#apdu-status", Static).update(
            f"{result['apdu']} -> {result['status_word']} {result['status_meaning']} "
            f"({result['elapsed_ms']:.3f} ms, {'WRITE' if result['write_class'] else 'read'})"
        )


__all__ = ["ApduPane", "SecurityPane"]
