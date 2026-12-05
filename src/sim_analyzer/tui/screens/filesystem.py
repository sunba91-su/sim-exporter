from __future__ import annotations

import contextlib

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Static, Tree

from sim_analyzer.decoders.generic import hexdump
from sim_analyzer.models import AnalysisReport, FileEntry
from sim_analyzer.tui.screens.common import ReportPane
from sim_analyzer.tui.widgets.tables import status_text


class FilesystemPane(Vertical):
    def __init__(self) -> None:
        super().__init__(id="filesystem", classes="report-pane")
        self.entries: list[FileEntry] = []
        self.report: AnalysisReport | None = None
        self._selected: FileEntry | None = None

    def compose(self):  # type: ignore[no-untyped-def]
        yield Input(placeholder="Filter by path, file, or status…", id="file-filter")
        with Horizontal(id="filesystem-body"):
            yield Tree("UICC Filesystem", id="fs-tree")
            with Vertical(id="file-detail"):
                yield Static("Select a file to inspect it.", id="file-meta")
                with Horizontal(id="crud-actions"):
                    yield Button("Edit", id="crud-edit")
                    yield Button("Create", id="crud-create")
                    yield Button("Delete", id="crud-delete", variant="error")
                yield Static("", id="file-crud-status")
                yield Static("", id="file-data")

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        self.report = report
        self.entries = report.files
        if self._selected is not None and not any(
            entry.path == self._selected.path and entry.fid == self._selected.fid
            for entry in self.entries
        ):
            self._selected = None
        self._rebuild()

    def clear_content(self) -> None:
        self.entries = []
        self.report = None
        self._selected = None
        with contextlib.suppress(Exception):
            self.query_one("#fs-tree", Tree).clear()
            self.query_one("#file-meta", Static).update("No current snapshot.")
            self.query_one("#file-data", Static).update("")

    def _rebuild(self) -> None:
        try:
            tree = self.query_one("#fs-tree", Tree)
        except Exception:
            return
        filter_value = ""
        with contextlib.suppress(Exception):
            filter_value = self.query_one("#file-filter", Input).value.strip().lower()
        tree.clear()
        tree.root.expand()
        grouped: dict[str, list[FileEntry]] = {}
        for entry in self.entries:
            if filter_value and filter_value not in entry.path.lower() and filter_value not in entry.status.value:
                continue
            grouped.setdefault(entry.app, []).append(entry)
        for app, entries in grouped.items():
            app_node = tree.root.add(f"{app} ({len(entries)})", expand=True)
            for entry in entries:
                marker = {
                    "readable": "●",
                    "confirmed": "◐",
                    "restricted": "◆",
                    "not_found": "○",
                    "model_only": "·",
                }.get(entry.status.value, "?")
                app_node.add_leaf(
                    f"{marker} {entry.name}  [{entry.status.value}]",
                    data=entry,
                )
        if self._selected is not None:
            self._show_entry(self._selected)

    def show_crud_status(self, message: str) -> None:
        with contextlib.suppress(Exception):
            self.query_one("#file-crud-status", Static).update(message)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "file-filter":
            self._rebuild()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id not in {"crud-edit", "crud-create", "crud-delete"}:
            return
        if self._selected is None:
            self.query_one("#file-crud-status", Static).update("Select a file first.")
            return
        action = event.button.id.removeprefix("crud-")
        opener = getattr(self.app, "open_crud", None)
        if opener is None:
            self.query_one("#file-crud-status", Static).update("CRUD service unavailable.")
            return
        opener(action, self._selected)

    def on_tree_node_selected(self, event: Tree.NodeSelected) -> None:
        entry = event.node.data
        if isinstance(entry, FileEntry):
            self._selected = entry
            self._show_entry(entry)
            setter = getattr(self.app, "set_selected_file", None)
            if setter is not None:
                setter(entry)

    def _show_entry(self, entry: FileEntry) -> None:
        metadata = Table.grid(padding=(0, 2))
        metadata.add_column(style="cyan", no_wrap=True)
        metadata.add_column(overflow="fold")
        metadata.add_row("Path", entry.path)
        metadata.add_row("FID", entry.fid)
        metadata.add_row("Status", status_text(entry.status.value))
        metadata.add_row("Structure", entry.structure.value)
        metadata.add_row("Size", str(entry.size if entry.size is not None else "-"))
        metadata.add_row("Records", str(entry.record_count if entry.record_count is not None else len(entry.records)))
        metadata.add_row("Readable", str(entry.readable))
        metadata.add_row("Partial", "yes" if entry.partial else "no")
        if entry.fcp:
            metadata.add_row("Lifecycle", entry.fcp.lifecycle or "-")
            metadata.add_row("Security", str(entry.fcp.security_attributes))
        if entry.reason:
            metadata.add_row("Reason", entry.reason)
        if entry.warnings:
            metadata.add_row("Warnings", "; ".join(entry.warnings))
        raw = entry.raw or ""
        if raw and all(character in "0123456789ABCDEF" for character in raw.upper()):
            try:
                raw_view = "\n".join(hexdump(bytes.fromhex(raw)))
            except ValueError:
                raw_view = raw
        else:
            raw_view = raw or "(no raw data)"
        decoded = str(entry.decoded)
        self.query_one("#file-meta", Static).update(Panel(metadata, title=entry.name))
        self.query_one("#file-data", Static).update(
            Group(
                Panel(Text(decoded, overflow="fold"), title="Decoded Content"),
                Panel(Text(raw_view), title="Raw Hex"),
            )
        )


class FileInspectorPane(ReportPane):
    def __init__(self) -> None:
        super().__init__(pane_id="inspector")
        self.entry: FileEntry | None = None

    def update_report(self, report: AnalysisReport, **kwargs: object) -> None:
        super().update_report(report, **kwargs)  # type: ignore[arg-type]
        if self.entry is not None and not any(
            candidate.path == self.entry.path and candidate.fid == self.entry.fid
            for candidate in report.files
        ):
            self.entry = None
        if self.entry is None:
            self.entry = next((item for item in report.files if item.readable), None)
        if self.entry is not None:
            self.show_entry(self.entry)
        else:
            self.update("No verified file selected.")

    def clear_content(self) -> None:
        self.entry = None
        self.update("No current snapshot.")

    def show_crud_status(self, message: str) -> None:
        with contextlib.suppress(Exception):
            self.query_one("#file-crud-status", Static).update(message)

    def show_entry(self, entry: FileEntry) -> None:
        self.entry = entry
        table = Table.grid(padding=(0, 2))
        table.add_column(style="cyan", no_wrap=True)
        table.add_column(overflow="fold")
        table.add_row("Path", entry.path)
        table.add_row("FID", entry.fid)
        table.add_row("Status", status_text(entry.status.value))
        table.add_row("Structure", entry.structure.value)
        table.add_row("Size", str(entry.size))
        table.add_row("Partial", "yes" if entry.partial else "no")
        table.add_row("Warnings", "; ".join(entry.warnings) or "-")
        table.add_row("Decoded", str(entry.decoded))
        table.add_row("Raw", entry.raw or "-")
        self.update(Panel(table, title="File Inspector"))
