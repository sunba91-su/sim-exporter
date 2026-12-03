from __future__ import annotations

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sim_analyzer.models import AnalysisReport
from sim_analyzer.tui.screens.common import ReportPane


class NetworkPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="network")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        network = report.network
        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="cyan", no_wrap=True)
        summary.add_column()
        summary.add_row("Service provider name", network.spn or "-")
        summary.add_row("Home operator hint", network.home_operator or "-")
        summary.add_row("Current registration", network.registered_network_claim)
        summary.add_row(
            "SPDI", ", ".join(item.plmn for item in network.spdi) or "-"
        )
        pnn = Table(title="PNN Records", expand=True)
        pnn.add_column("Record", justify="right")
        pnn.add_column("Network name")
        for name_item in network.pnn:
            pnn.add_row(str(name_item.record), name_item.text or "-")
        opl = Table(title="OPL Mappings", expand=True)
        opl.add_column("Rec", justify="right")
        opl.add_column("PLMN")
        opl.add_column("LAC min")
        opl.add_column("LAC max")
        opl.add_column("PNN")
        opl.add_column("Name")
        for opl_item in network.opl:
            opl.add_row(
                str(opl_item.record),
                opl_item.plmn,
                opl_item.lac_min,
                opl_item.lac_max,
                str(opl_item.pnn_record or "-"),
                opl_item.network_name or "-",
            )
        lists = Table(title="PLMN Lists", expand=True)
        lists.add_column("List")
        lists.add_column("Values")
        for label, values in (
            ("PLMNwAcT", network.plmn),
            ("HPLMNwAcT", network.hplmn),
            ("OPLMNwAcT", network.oplmn),
            ("EHPLMN", network.ehplmn),
        ):
            lists.add_row(label, ", ".join(item.plmn for item in values) or "-")
        self.update(
            Group(
                Panel(summary, title="Network Analyzer", border_style="#38bdf8"),
                pnn,
                opl,
                lists,
                Panel(
                    Text(
                        "Card-only reads do not establish the currently registered network.",
                        style="dim",
                    )
                ),
            )
        )


class ServicePane(ReportPane):
    def __init__(self, *, pane_id: str, table_key: str, title: str) -> None:
        super().__init__(pane_id=pane_id)
        self.table_key = table_key
        self.title = title

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        table_data = report.services.get(self.table_key)
        if table_data is None:
            self.update(Panel(Text(f"{self.title} is not present or readable.", style="yellow")))
            return
        table = Table(title=self.title, expand=True)
        table.add_column("No.", justify="right")
        table.add_column("Service")
        table.add_column("Available")
        table.add_column("Enabled")
        table.add_column("Reserved")
        for service in table_data.entries:
            if not (service.available or service.enabled):
                continue
            table.add_row(
                str(service.number),
                service.name,
                "yes" if service.available else "no",
                "-" if service.enabled is None else ("yes" if service.enabled else "no"),
                "yes" if service.reserved else "-",
            )
        self.update(
            Group(
                Panel(
                    Text(
                        f"Raw {table_data.raw} · {table_data.available_count} set bits · "
                        f"{table_data.standard or ''}"
                    )
                ),
                table,
            )
        )
