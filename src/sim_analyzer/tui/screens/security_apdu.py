from __future__ import annotations

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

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


class ApduPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="apdu")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        table = Table(title="APDU Monitor (sanitized)", expand=True)
        table.add_column("#", justify="right")
        table.add_column("Command", overflow="fold")
        table.add_column("SW")
        table.add_column("Meaning")
        table.add_column("ms", justify="right")
        table.add_column("Response", overflow="fold")
        for entry in report.apdu_log[-200:]:
            table.add_row(
                str(entry.sequence),
                entry.command,
                entry.status_word,
                entry.status_meaning,
                f"{entry.elapsed_ms:.3f}",
                entry.response,
            )
        self.update(
            Group(
                Panel(
                    Text(
                        f"{len(report.apdu_log)} read-only APDUs · policy-gated · "
                        "responses sanitized in the default view"
                    )
                ),
                table,
            )
        )
