from __future__ import annotations

import time
from collections.abc import Callable

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static, TextArea

from oyster_pki.domain.errors import OysterError
from oyster_pki.domain.passwords import GeneratorOptions, Strength
from oyster_pki.domain.records import OtpSpec, Record, otp_text
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.tui.clipboard import copy_text

MASK = "••••••••"
TAG_SEPARATOR = ","
OTP_REFRESH_SECONDS = 1.0
_NEW_VAULT_INPUTS = ("vault_name", "vault_pass1", "vault_pass2")


def record_text(record: Record, reveal: bool) -> str:
    rows = [
        ("Username", record.username),
        ("Password", record.password if reveal else (MASK if record.password else "")),
        ("URL", record.url),
        ("Tags", ", ".join(record.tags)),
        ("Expires", record.expires.isoformat() if record.expires else ""),
    ]
    rows += [(f.name, f.value if reveal or not f.protected else MASK) for f in record.fields]
    rows += [("Attachment", a.name) for a in record.attachments]
    lines = [f"{caption:<12} {value}" for caption, value in rows if value]
    if record.notes:
        lines += ["", record.notes]
    return "\n".join(lines)


class RecordModal(ModalScreen[str | None]):
    """A record's details: copy username/password/code, reveal, or ask to edit."""

    BINDINGS = [Binding("escape", "close", "Close"), Binding("r", "reveal", "Reveal")]

    def __init__(
        self, name: str, record: Record, otp: Callable[[OtpSpec, float], tuple[str, int]]
    ) -> None:
        super().__init__()
        self._entry = name
        self._record = record
        self._otp = otp
        self._reveal = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Label(self._entry, classes="title")
            yield Static(record_text(self._record, False), id="body", markup=False)
            yield Static("", id="otp", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Copy user", id="copy_user")
                yield Button("Copy password", id="copy_password", variant="success")
                if self._record.otp:
                    yield Button("Copy code", id="copy_code")
                yield Button("Reveal [r]", id="reveal")
                yield Button("Edit", id="edit")
                yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        if self._record.otp:
            self._tick()
            self.set_interval(OTP_REFRESH_SECONDS, self._tick)

    def _tick(self) -> None:
        if self._record.otp:
            code, left = self._otp(self._record.otp, time.time())
            self.query_one("#otp", Static).update(f"One-time code {code}  ({left}s)")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        values = {"copy_user": self._record.username, "copy_password": self._record.password}
        key = event.button.id or ""
        if key in values:
            self._copy(key.removeprefix("copy_"), values[key])
        elif key == "copy_code" and self._record.otp:
            self._copy("code", self._otp(self._record.otp, time.time())[0])
        elif key == "reveal":
            self.action_reveal()
        else:
            self.dismiss("edit" if key == "edit" else None)

    def _copy(self, what: str, value: str) -> None:
        method = copy_text(self.app, value)
        self.app.notify(f"Copied the {what} via {method}; clear the clipboard after use.")

    def action_reveal(self) -> None:
        self._reveal = not self._reveal
        self.query_one("#body", Static).update(record_text(self._record, self._reveal))

    def action_close(self) -> None:
        self.dismiss(None)


Tools = tuple[
    Callable[[GeneratorOptions], str], Callable[[str], Strength], Callable[[RecordForm], object]
]


class RecordFormModal(ModalScreen[RecordForm | None]):
    """Add or edit a record (custom fields and files: desktop app or CLI)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, name: str, record: Record | None, tools: Tools) -> None:
        super().__init__()
        self._entry = name
        self._original = name if record else None
        self._record = record or Record()
        self._generate, self._rate, self._check = tools

    def compose(self) -> ComposeResult:
        current = self._record
        with VerticalScroll(classes="dialog wide"):
            yield Label("Edit record" if self._original else "New record", classes="title")
            yield Input(self._entry, placeholder="Group/Title", id="name")
            yield Input(current.username, placeholder="Username", id="username")
            yield Input(current.password, placeholder="Password", password=True, id="password")
            yield Static("", id="strength", classes="dim", markup=False)
            yield Input(current.url, placeholder="URL", id="url")
            yield Input(", ".join(current.tags), placeholder="Tags, comma separated", id="tags")
            yield Input(otp_text(current.otp), placeholder="OTP secret or URI", id="otp")
            yield TextArea(current.notes, id="notes")
            yield Static("", id="problem", classes="warning", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Generate", id="generate")
                yield Button("Save", id="save", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "password":
            rating = self._rate(event.value)
            text = f"{rating.level.value} · {rating.bits:.0f} bits" if event.value else ""
            self.query_one("#strength", Static).update(text)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        key = event.button.id
        if key == "generate":
            self.query_one("#password", Input).value = self._generate(GeneratorOptions())
        elif key == "save":
            self._save()
        else:
            self.dismiss(None)

    def form(self) -> RecordForm:
        def value(widget_id: str) -> str:
            return self.query_one(f"#{widget_id}", Input).value

        values: dict[str, object] = {
            **self._record.model_dump(),
            "username": value("username"),
            "password": value("password"),
            "url": value("url").strip(),
            "tags": [t for t in value("tags").split(TAG_SEPARATOR) if t.strip()],
            "otp": value("otp"),
            "notes": self.query_one("#notes", TextArea).text,
        }
        return RecordForm(value("name").strip(), values, self._original)

    def _save(self) -> None:
        form = self.form()
        try:
            self._check(form)
        except OysterError as exc:
            self.query_one("#problem", Static).update(str(exc))
            return
        self.dismiss(form)

    def action_cancel(self) -> None:
        self.dismiss(None)


class NewVaultModal(ModalScreen[tuple[str, str] | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label("New vault (own passphrase and unlock factors)", classes="title")
            yield Input(placeholder="name: a-z, 0-9 and '-'", id="vault_name")
            yield Input(password=True, placeholder="passphrase (min 12)", id="vault_pass1")
            yield Input(password=True, placeholder="repeat passphrase", id="vault_pass2")
            yield Static("", id="problem", classes="warning", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Create", id="create", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "create":
            self.dismiss(None)
            return
        name, first, second = (
            self.query_one(f"#{w}", Input).value
            for w in ("vault_name", "vault_pass1", "vault_pass2")
        )
        if first != second:
            self.query_one("#problem", Static).update("Passphrases do not match")
            return
        self.dismiss((name.strip(), first))

    def action_cancel(self) -> None:
        self.dismiss(None)
