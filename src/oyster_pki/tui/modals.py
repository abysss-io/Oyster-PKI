from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static, TextArea

from oyster_pki.domain.constants import RevocationReason
from oyster_pki.domain.tls_constants import NOTE_MAX_CHARS
from oyster_pki.tui.widgets import SecretBox, labeled


class PassphraseModal(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, label: str, retry: bool) -> None:
        super().__init__()
        self._label = label
        self._retry = retry

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(f"Enter {self._label}")
            if self._retry:
                yield Static("Wrong passphrase, try again.", classes="error")
            yield Input(password=True, id="secret")
            with Horizontal(classes="buttons"):
                yield Button("Unlock", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#secret", Input).focus()

    def on_input_submitted(self) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ok":
            self._submit()
        else:
            self.dismiss(None)

    def _submit(self) -> None:
        self.dismiss(self.query_one("#secret", Input).value or None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class MessageModal(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("enter", "close", "Close")]

    def __init__(self, title: str, body: str, secret: str | None = None) -> None:
        super().__init__()
        self._title = title
        self._body = body
        self._secret = secret

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Label(self._title, classes="title")
            yield Static(self._body, markup=False)
            if self._secret:
                yield Label("Bundle password (shown once, not stored):", classes="warning")
                yield SecretBox(self._secret)
            yield Button("Close", variant="primary", id="close")

    def on_button_pressed(self) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class RevokeModal(ModalScreen[RevocationReason | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self._slug = slug

    def compose(self) -> ComposeResult:
        reasons = [(r.value, r.value) for r in RevocationReason]
        with Vertical(classes="dialog"):
            yield Label(f"Revoke {self._slug}? This cannot be undone.", classes="title")
            yield labeled("Reason", "revoke_reason")
            yield Select(
                reasons, value=RevocationReason.UNSPECIFIED.value, allow_blank=False, id="reason"
            )
            with Horizontal(classes="buttons"):
                yield Button("Revoke", variant="error", id="yes")
                yield Button("Cancel", variant="primary", id="no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "yes":
            self.dismiss(None)
            return
        self.dismiss(RevocationReason(str(self.query_one("#reason", Select).value)))

    def action_cancel(self) -> None:
        self.dismiss(None)


class NoteModal(ModalScreen[str | None]):
    """Edit the comment kept next to a certificate; Save returns the text, empty clears it."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, slug: str, note: str) -> None:
        super().__init__()
        self._slug = slug
        self._note = note

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Label(f"Note for {self._slug}", classes="title", markup=False)
            yield TextArea(self._note, id="note")
            yield Static(f"Up to {NOTE_MAX_CHARS} characters. Empty removes it.", classes="dim")
            with Horizontal(classes="buttons"):
                yield Button("Save", variant="primary", id="save")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#note", TextArea).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "save":
            self.dismiss(self.query_one("#note", TextArea).text)
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
