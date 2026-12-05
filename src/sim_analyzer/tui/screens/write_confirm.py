from __future__ import annotations

from typing import ClassVar

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static

from sim_analyzer.core.write_authorization import WRITE_CONFIRMATION_PHRASE


class WriteConfirmScreen(ModalScreen[bool]):
    """Modal confirmation for a write-class raw APDU."""

    BINDINGS: ClassVar[list[Binding]] = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, raw: str) -> None:
        super().__init__()
        self.raw = raw

    def compose(self) -> ComposeResult:
        with Container(id="write-confirm"), Vertical():
                yield Static(
                    "DESTRUCTIVE OPERATION\n\n"
                    "This APDU can permanently change or destroy card data. "
                    "It will be sent exactly once and is not reversible by SCA.",
                    id="write-warning",
                )
                yield Static(f"APDU: {self.raw}", id="write-apdu")
                yield Input(
                    placeholder=f'Type "{WRITE_CONFIRMATION_PHRASE}"',
                    id="confirm-phrase",
                )
                with Horizontal():
                    yield Button("Send once", id="confirm-write", variant="error")
                    yield Button("Cancel", id="cancel-write")
                yield Static("", id="write-error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel-write":
            self.dismiss(False)
            return
        if event.button.id != "confirm-write":
            return
        phrase = self.query_one("#confirm-phrase", Input).value
        if phrase != WRITE_CONFIRMATION_PHRASE:
            self.query_one("#write-error", Static).update("Confirmation phrase does not match.")
            return
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)
