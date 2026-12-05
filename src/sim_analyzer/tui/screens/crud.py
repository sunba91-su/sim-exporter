from __future__ import annotations

import json
from typing import Any, ClassVar

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Select, Static, TextArea

from sim_analyzer.core.write_authorization import WRITE_CONFIRMATION_PHRASE
from sim_analyzer.crud.encoders import payload_for_editor
from sim_analyzer.crud.models import CrudRequest, MutationOperation
from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.models import FileEntry

DECODED_SUPPORTED = {
    "spn",
    "pnn",
    "opl",
    "spdi",
    "plmn_act",
    "plmn",
    "ust",
    "est",
    "ist",
    "language",
    "domain",
}


class CrudScreen(ModalScreen[CrudRequest | None]):
    """One destructive CRUD operation with preview and ADM confirmation."""

    BINDINGS: ClassVar[list[Binding]] = [Binding("escape", "cancel", "Cancel")]

    def __init__(
        self,
        action: MutationOperation,
        definition: FileDefinition,
        entry: FileEntry,
    ) -> None:
        super().__init__()
        self.action = action
        self.definition = definition
        self.entry = entry

    def compose(self) -> ComposeResult:
        with Container(id="crud-dialog"), Vertical():
            yield Static(
                "DESTRUCTIVE CARD MUTATION\n"
                "A backup is attempted, but SCA cannot undo a failed write.",
                id="crud-warning",
            )
            yield Static(
                f"{self.action.value.upper()}  {self.definition.path}  "
                f"({self.definition.fid_hex})",
                id="crud-path",
            )
            if self.action == MutationOperation.UPDATE:
                initial_mode = (
                    "decoded"
                    if self.definition.decoder in DECODED_SUPPORTED
                    else "raw"
                )
                yield Select(
                    [("Decoded JSON", "decoded"), ("Raw hex", "raw")],
                    value=initial_mode,
                    allow_blank=False,
                    id="crud-mode",
                )
                initial = self._initial_payload(initial_mode)
                yield TextArea(initial, id="crud-payload", language=None)
            else:
                yield Static(
                    "The registry definition supplies the FID, structure, and size. "
                    "No arbitrary FID is accepted.",
                    id="crud-note",
                )
            yield Select(
                [("ADM1 (0x0A)", 0x0A), ("PIN1 (0x01)", 0x01)],
                value=0x0A,
                allow_blank=False,
                id="crud-key-reference",
            )
            yield Input(
                placeholder="ADM/PIN secret (hidden)",
                password=True,
                id="crud-adm",
            )
            yield Input(
                placeholder=f'Type "{WRITE_CONFIRMATION_PHRASE}"',
                id="crud-phrase",
            )
            with Horizontal():
                yield Button("Apply once", id="crud-save", variant="error")
                yield Button("Cancel", id="crud-cancel")
            yield Static("", id="crud-error")

    def _initial_payload(self, mode: str) -> str:
        if mode == "raw":
            return self.entry.raw or ""
        try:
            return json.dumps(
                payload_for_editor(self.definition, self.entry.decoded),
                indent=2,
            )
        except (TypeError, ValueError):
            return ""

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "crud-mode" or event.value == Select.BLANK:
            return
        text = self._initial_payload(str(event.value))
        self.query_one("#crud-payload", TextArea).load_text(text)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "crud-cancel":
            self.dismiss(None)
            return
        if event.button.id != "crud-save":
            return
        phrase = self.query_one("#crud-phrase", Input).value
        adm = self.query_one("#crud-adm", Input).value
        key_reference = int(self.query_one("#crud-key-reference", Select).value)
        if phrase != WRITE_CONFIRMATION_PHRASE:
            self.query_one("#crud-error", Static).update("Confirmation phrase does not match.")
            return
        if not adm:
            self.query_one("#crud-error", Static).update("ADM secret is required.")
            return
        payload: Any = None
        raw_mode = False
        if self.action == MutationOperation.UPDATE:
            mode = self.query_one("#crud-mode", Select).value
            text = self.query_one("#crud-payload", TextArea).text
            raw_mode = mode == "raw"
            try:
                payload = text if raw_mode else json.loads(text)
            except json.JSONDecodeError as exc:
                self.query_one("#crud-error", Static).update(f"Invalid JSON: {exc}")
                return
            if raw_mode:
                try:
                    bytes.fromhex(text.replace(" ", "").replace("\n", ""))
                except ValueError as exc:
                    self.query_one("#crud-error", Static).update(f"Invalid raw hex: {exc}")
                    return
        self.dismiss(
            CrudRequest(
                action=self.action,
                path=self.definition.path,
                adm=adm,
                phrase=phrase,
                key_reference=key_reference,
                payload=payload,
                raw_mode=raw_mode,
            )
        )

    def action_cancel(self) -> None:
        self.dismiss(None)
