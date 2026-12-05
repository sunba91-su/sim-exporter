from __future__ import annotations

import contextlib
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from rich.panel import Panel
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import ContentSwitcher, Footer, Header, Label, ListItem, ListView, Static

from sim_analyzer.applications.analyzer import CardAnalyzer
from sim_analyzer.config import AppConfig
from sim_analyzer.core.backend import PcscBackend
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.raw_apdu import (
    is_read_only_apdu,
    parse_raw_apdu,
    sanitize_raw_apdu,
    sanitize_raw_response,
)
from sim_analyzer.core.write_authorization import WRITE_CONFIRMATION_PHRASE, WriteAuthorization
from sim_analyzer.crud.models import CrudRequest, MutationOperation
from sim_analyzer.crud.service import CrudService
from sim_analyzer.doctor import DoctorReport, run_doctor
from sim_analyzer.exceptions import SCAError
from sim_analyzer.exporters.base import export_report
from sim_analyzer.filesystem.registry import get_definition
from sim_analyzer.models import AnalysisReport, FileEntry, FileStatus, FileStructure
from sim_analyzer.security.redaction import Redactor
from sim_analyzer.tui.screens import (
    NAVIGATION,
    PANES,
    DashboardPane,
    FileInspectorPane,
)
from sim_analyzer.tui.screens.crud import CrudScreen
from sim_analyzer.tui.screens.security_apdu import ApduPane
from sim_analyzer.tui.screens.write_confirm import WriteConfirmScreen


class SCAApp(App[None]):
    """Interactive, non-blocking SIM card analysis console."""

    CSS_PATH = "styles.tcss"
    TITLE = "SIM Card Analyzer"
    SUB_TITLE = "Read-only UICC inspection"
    BINDINGS: ClassVar[list[Binding]] = [
        Binding("f1", "show_help", "Help"),
        Binding("f2", "dashboard", "Dashboard"),
        Binding("f3", "filesystem", "Filesystem"),
        Binding("f4", "network", "Network"),
        Binding("f5", "refresh", "Refresh"),
        Binding("f6", "services", "Services"),
        Binding("f7", "apdu", "APDU"),
        Binding("f8", "export", "Export"),
        Binding("ctrl+q", "quit_app", "Quit"),
    ]

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        backend: Any = None,
        auto_scan: bool = True,
    ) -> None:
        super().__init__()
        self.config = config or AppConfig()
        self.backend = backend
        self.auto_scan = auto_scan
        self.report: AnalysisReport | None = None
        self.display_report: AnalysisReport | None = None
        self.readers: list[Any] = []
        self.doctor: DoctorReport | None = None
        self.scanning = False
        self.last_error: str | None = None
        self.selected_file: FileEntry | None = None
        self.io_lock = threading.Lock()

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="shell"):
            yield ListView(
                *[
                    ListItem(Label(f"{index + 1:02d}  {label}"), id=pane_id)
                    for index, (pane_id, label) in enumerate(NAVIGATION)
                ],
                id="sidebar",
            )
            with ContentSwitcher(initial="dashboard", id="content"):
                for pane_factory in PANES:
                    yield pane_factory()
        yield Footer()

    def on_mount(self) -> None:
        self.theme = "textual-dark"
        if self.auto_scan:
            self.call_after_refresh(self.start_scan)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.item.id:
            self.show_pane(event.item.id)

    def show_pane(self, pane_id: str) -> None:
        try:
            switcher = self.query_one("#content", ContentSwitcher)
            switcher.current = pane_id
            for index, (known_id, _label) in enumerate(NAVIGATION):
                if known_id == pane_id:
                    sidebar = self.query_one("#sidebar", ListView)
                    if sidebar.index != index:
                        sidebar.index = index
                    break
        except Exception:
            pass

    def start_scan(self) -> None:
        if self.scanning:
            return
        self.scanning = True
        self.last_error = None
        self.notify("Scanning card in a background worker…", timeout=3)
        self.run_worker(
            self._scan_worker,
            thread=True,
            exclusive=True,
            group="scan",
            exit_on_error=False,
        )

    def _make_backend(self) -> Any:
        if self.backend is not None:
            return self.backend
        if os.environ.get("SCA_BACKEND", "").lower() in {"mock", "demo", "1"}:
            from sim_analyzer.testing.mock_backend import MockCardBackend

            self.backend = MockCardBackend()
            return self.backend
        self.backend = PcscBackend()
        return self.backend

    def _scan_worker(self) -> Any:
        try:
            with self.io_lock:
                backend = self._make_backend()
                session = CardSession(backend, self.config)
                session.connect()
                try:
                    report = CardAnalyzer(session, self.config).analyze()
                    readers = session.list_readers()
                finally:
                    session.disconnect()
                try:
                    doctor = run_doctor(backend, self.config)
                except Exception:
                    doctor = None
            result: Any = (report, readers, doctor)
        except BaseException as exc:  # worker boundary must not kill the UI
            result = exc
        self.call_from_thread(self._handle_scan_result, result)
        return result

    def _handle_scan_result(self, payload: Any) -> None:
        self.scanning = False
        if isinstance(payload, BaseException):
            self.last_error = f"{type(payload).__name__}: {payload}"
            self.notify(self.last_error, severity="error", timeout=8)
            self.report = None
            self.display_report = None
            self.readers = []
            self.doctor = None
            self.selected_file = None
            self._clear_views()
            dashboard = self.query_one(DashboardPane)
            dashboard.update(
                Panel(
                    Text(f"Card scan failed\n\n{self.last_error}", style="red"),
                    title="SIM Card Analyzer",
                    border_style="red",
                )
            )
            return
        report, readers, doctor = payload
        self.report = report
        self.display_report = Redactor(redact=self.config.redact).redact_report(report)
        self.readers = readers
        self.doctor = doctor
        if self.selected_file is not None:
            current = next(
                (
                    entry
                    for entry in self.display_report.files
                    if entry.path == self.selected_file.path
                    and entry.fid == self.selected_file.fid
                ),
                None,
            )
            self.selected_file = current
        self.refresh_views()
        self.notify(
            f"Loaded {len(report.applications)} applications and {len(report.files)} files",
            severity="information",
            timeout=4,
        )

    def refresh_views(self) -> None:
        if self.display_report is None:
            return
        for pane in self.query(".report-pane"):
            updater = getattr(pane, "update_report", None)
            if updater is not None:
                updater(self.display_report, readers=self.readers, doctor=self.doctor)

    def _clear_views(self) -> None:
        for pane in self.query(".report-pane"):
            clearer = getattr(pane, "clear_content", None)
            if clearer is not None:
                clearer()
        inspector = self.query_one(FileInspectorPane)
        inspector.entry = None

    def set_selected_file(self, entry: FileEntry) -> None:
        self.selected_file = entry
        inspector = self.query_one(FileInspectorPane)
        inspector.show_entry(entry)

    def export_report(self, fmt: str, directory: str) -> None:
        if self.report is None:
            self.notify("No report is available yet. Press F5 to scan.", severity="warning")
            return
        report = self.report
        redact = self.config.redact

        def work() -> None:
            extension = {"json": "json", "markdown": "md", "csv": "csv", "html": "html"}[fmt]
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            path = Path(directory).expanduser() / f"sca-{stamp}.{extension}"
            try:
                written = export_report(report, fmt, path, redact=redact)
                self.call_from_thread(self._export_done, str(written), fmt)
            except Exception as exc:
                self.call_from_thread(self._export_failed, str(exc))

        self.run_worker(work, thread=True, group="export", exclusive=True)

    def _export_done(self, path: str, fmt: str) -> None:
        self.notify(f"{fmt.upper()} report written to {path}", timeout=6)
        with contextlib.suppress(Exception):
            self.query_one("#report-status", Static).update(f"Wrote {path}")

    def _export_failed(self, message: str) -> None:
        self.notify(f"Export failed: {message}", severity="error", timeout=8)

    def open_crud(self, action: str, entry: FileEntry) -> None:
        if os.environ.get("SCA_ENABLE_WRITES") != "1":
            self.notify(
                "CRUD blocked: set SCA_ENABLE_WRITES=1 and restart the TUI.",
                severity="warning",
                timeout=8,
            )
            self._set_crud_status("CRUD blocked: SCA_ENABLE_WRITES=1 is not set.")
            return
        try:
            operation = MutationOperation(action)
        except ValueError:
            self.notify(f"Unknown CRUD action {action!r}", severity="error")
            return
        definition = get_definition(entry.app, entry.name)
        if definition is None:
            self.notify(f"{entry.path} is not a registry CRUD target", severity="warning")
            return
        if operation == MutationOperation.UPDATE and not entry.readable:
            self.notify("Select a fully readable file before editing.", severity="warning")
            return
        if operation == MutationOperation.CREATE and entry.status != FileStatus.NOT_FOUND:
            self.notify("Create is available only for a NOT_FOUND registry file.", severity="warning")
            return
        if operation == MutationOperation.DELETE and entry.status == FileStatus.NOT_FOUND:
            self.notify("The selected file is already absent.", severity="warning")
            return
        self.push_screen(
            CrudScreen(operation, definition, entry),
            lambda request: self._start_crud(request, definition),
        )

    def _set_crud_status(self, message: str) -> None:
        with contextlib.suppress(Exception):
            self.query_one("#file-crud-status", Static).update(message)

    def _start_crud(self, request: CrudRequest | None, definition: Any) -> None:
        if request is None:
            self._set_crud_status("CRUD cancelled; no APDU was sent.")
            return
        if request.phrase != WRITE_CONFIRMATION_PHRASE:
            self.notify("CRUD blocked: confirmation phrase mismatch", severity="error")
            return
        authorization = WriteAuthorization(
            enabled=True,
            phrase=request.phrase,
            operator_confirmed=True,
            source="tui",
        )
        self._set_crud_status(f"Applying {request.action.value}…")
        self.run_worker(
            lambda: self._crud_worker(request, definition, authorization),
            thread=True,
            group="crud",
            exclusive=True,
            exit_on_error=False,
        )

    def _crud_worker(
        self,
        request: CrudRequest,
        definition: Any,
        authorization: WriteAuthorization,
    ) -> Any:
        try:
            with self.io_lock:
                session = CardSession(self._make_backend(), self.config)
                session.connect()
                try:
                    service = CrudService(
                        session,
                        authorization,
                        backup_dir=Path(self.config.report_dir) / "backups",
                    )
                    service.verify_adm(request.adm, request.key_reference)
                    if request.action == MutationOperation.UPDATE:
                        if request.raw_mode:
                            raw = bytes.fromhex(
                                str(request.payload).replace(" ", "").replace("\n", "")
                            )
                            if definition.structure in (
                                FileStructure.LINEAR_FIXED,
                                FileStructure.CYCLIC,
                            ):
                                length = definition.record_length or len(raw)
                                records = [
                                    raw[index : index + length]
                                    for index in range(0, len(raw), length)
                                ]
                                result = service.update_file(definition, records=records)
                            else:
                                result = service.update_file(definition, data=raw)
                        else:
                            result = service.update_decoded(definition, request.payload)
                    elif request.action == MutationOperation.CREATE:
                        result = service.create_file(definition)
                    else:
                        result = service.delete_file(definition)
                finally:
                    session.disconnect()
            outcome: Any = result
        except BaseException as exc:
            outcome = exc
        self.call_from_thread(self._handle_crud_result, outcome)
        return outcome

    def _handle_crud_result(self, result: Any) -> None:
        if isinstance(result, BaseException):
            self._set_crud_status(f"CRUD failed: {result}")
            self.notify(f"CRUD failed: {result}", severity="error", timeout=10)
            return
        if result.verified:
            message = f"{result.operation.value.title()} verified: {result.path}"
            if result.backup_path:
                message += f" (backup: {result.backup_path})"
            self.notify(message, timeout=8)
            self._set_crud_status(message)
        else:
            message = f"{result.operation.value.title()} unverified: {result.message}"
            self.notify(message, severity="warning", timeout=10)
            self._set_crud_status(message)
        self.selected_file = None
        self.start_scan()

    def request_raw_apdu(self, raw: str, pane: ApduPane | None = None) -> None:
        try:
            apdu = parse_raw_apdu(raw)
        except SCAError as exc:
            self.notify(f"Malformed APDU: {exc}", severity="error")
            if pane is not None:
                pane.show_status(f"Malformed APDU: {exc}")
            return
        if is_read_only_apdu(apdu):
            self._start_raw_apdu(apdu, None, pane)
            return
        if os.environ.get("SCA_ENABLE_WRITES") != "1":
            message = "Write-class APDU blocked: set SCA_ENABLE_WRITES=1 and restart the TUI."
            self.notify(message, severity="warning", timeout=8)
            if pane is not None:
                pane.show_status(message)
            return
        self.push_screen(
            WriteConfirmScreen(sanitize_raw_apdu(apdu)),
            lambda confirmed: self._write_decision(confirmed, raw, pane),
        )

    def _write_decision(self, confirmed: bool | None, raw: str, pane: ApduPane | None) -> None:
        if not confirmed:
            if pane is not None:
                pane.show_status("Write cancelled; no APDU was sent.")
            return
        try:
            apdu = parse_raw_apdu(raw)
        except SCAError as exc:
            self.notify(f"Malformed APDU: {exc}", severity="error")
            return
        authorization = WriteAuthorization(
            enabled=True,
            phrase=WRITE_CONFIRMATION_PHRASE,
            operator_confirmed=True,
            source="tui",
        )
        self._start_raw_apdu(apdu, authorization, pane)

    def _start_raw_apdu(
        self,
        apdu: Any,
        authorization: WriteAuthorization | None,
        pane: ApduPane | None,
    ) -> None:
        if pane is not None:
            pane.show_status("Sending raw APDU…")
        self.run_worker(
            lambda: self._raw_worker(apdu, authorization),
            thread=True,
            group="raw-apdu",
            exclusive=True,
            exit_on_error=False,
        )

    def _raw_worker(
        self, apdu: Any, authorization: WriteAuthorization | None
    ) -> Any:
        try:
            with self.io_lock:
                session = CardSession(self._make_backend(), self.config)
                session.connect()
                try:
                    response = session.transmit_raw_authorized(
                        apdu, authorization, follow=False
                    )
                    elapsed = session.apdu_log[-1].elapsed_ms if session.apdu_log else 0.0
                finally:
                    session.disconnect()
            result: Any = {
                "apdu": sanitize_raw_apdu(apdu),
                "write_class": not is_read_only_apdu(apdu),
                "response": sanitize_raw_response(apdu, response.hex()),
                "status_word": response.sw_hex,
                "status_meaning": response.info.meaning,
                "elapsed_ms": elapsed,
            }
        except BaseException as exc:
            result = exc
        self.call_from_thread(self._handle_raw_result, result)
        return result

    def _handle_raw_result(self, result: Any) -> None:
        pane = self.query_one(ApduPane)
        if isinstance(result, BaseException):
            pane.show_status(f"Raw APDU failed: {result}")
            self.notify(f"Raw APDU failed: {result}", severity="error", timeout=8)
            return
        pane.show_result(result)
        self.notify(
            f"Raw {'WRITE' if result['write_class'] else 'read'} APDU: "
            f"{result['status_word']} {result['status_meaning']}",
            timeout=6,
        )

    def action_show_help(self) -> None:
        self.show_pane("about")

    def action_dashboard(self) -> None:
        self.show_pane("dashboard")

    def action_filesystem(self) -> None:
        self.show_pane("filesystem")

    def action_network(self) -> None:
        self.show_pane("network")

    def action_refresh(self) -> None:
        self.start_scan()

    def action_services(self) -> None:
        self.show_pane("usim")

    def action_apdu(self) -> None:
        self.show_pane("apdu")

    def action_export(self) -> None:
        self.export_report("markdown", self.config.report_dir)

    def action_quit_app(self) -> None:
        self.exit()
