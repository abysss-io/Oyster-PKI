from __future__ import annotations

from dataclasses import dataclass

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static


@dataclass(frozen=True)
class TextField:
    key: str
    placeholder: str
    value: str = ""


class FieldsModal(ModalScreen[dict[str, str] | None]):
    """A few plain text inputs (paths, names); OK returns them stripped, keyed by field."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, hint: str, fields: tuple[TextField, ...], ok: str) -> None:
        super().__init__()
        self._title, self._hint, self._fields, self._ok = title, hint, fields, ok

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Label(self._title, classes="title", markup=False)
            for field in self._fields:
                yield Input(field.value, placeholder=field.placeholder, id=field.key)
            yield Static(self._hint, classes="dim", markup=False)
            with Horizontal(classes="buttons"):
                yield Button(self._ok, variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "ok":
            self.dismiss(None)
            return
        self.dismiss(
            {f.key: self.query_one(f"#{f.key}", Input).value.strip() for f in self._fields}
        )

    def action_cancel(self) -> None:
        self.dismiss(None)
