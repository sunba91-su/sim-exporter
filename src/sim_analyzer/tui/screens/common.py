from __future__ import annotations

from typing import Any

from textual.widgets import Static

from sim_analyzer.models import AnalysisReport


class ReportPane(Static):
    """Base class for a pane that renders the current analysis snapshot."""

    def __init__(self, *, pane_id: str, title: str = "") -> None:
        super().__init__(id=pane_id, classes="report-pane")
        self.pane_title = title
        self.report: AnalysisReport | None = None
        self.readers: list[Any] = []
        self.doctor: Any = None

    def update_report(
        self,
        report: AnalysisReport,
        *,
        readers: list[Any] | None = None,
        doctor: Any = None,
    ) -> None:
        self.report = report
        if readers is not None:
            self.readers = readers
        if doctor is not None:
            self.doctor = doctor

    def clear_content(self) -> None:
        self.update("")
