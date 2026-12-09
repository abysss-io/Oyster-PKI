from __future__ import annotations

from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Static

from oyster_pki.domain.errors import InputError
from oyster_pki.facade.describe import protection_lines
from oyster_pki.facade.vault_actions import VaultView
from oyster_pki.tui.widgets import AppHeader, HelpButton, PassphraseFields, with_help

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp

_COLUMNS = ("name", "kind", "size", "added")
_LOCKED_TEXT = "Vault locked. Press u (or Unlock) and enter what it needs to open."
_EMPTY_TEXT = "No vault yet. Choose a vault passphrase to create one; root keys are sealed into it."


class VaultScreen(Screen[None]):
    HELP_TOPIC = "vault"
    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("u", "unlock", "Unlock"),
        Binding("k", "check", "Check"),
        Binding("s", "seal_roots", "Seal roots"),
    ]

    @property
    def tui(self) -> OysterApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        exists = self.tui.controller.has_vault()
        yield AppHeader()
        with VerticalScroll(classes="form"):
            with Horizontal(classes="field"):
                yield Static("Certificate vault", classes="title")
                yield HelpButton("vault")
            yield Static(_LOCKED_TEXT if exists else _EMPTY_TEXT, id="status", classes="dim")
            if exists:
                yield Static(self._protection(), id="protection", markup=False)
            if exists:
                yield DataTable(id="entries", cursor_type="row", zebra_stripes=True)
                with Horizontal(classes="actions"):
                    yield with_help(Button("Unlock [u]", id="unlock", variant="primary"), "vault")
                    yield with_help(Button("Check [k]", id="check"), "vault_check")
                    yield with_help(Button("Seal root keys [s]", id="seal_roots"), "vault_seal")
            else:
                yield PassphraseFields("Vault passphrase (min 12 characters)", "vault_passphrase")
                yield Button("Create vault", variant="primary", id="create")
        yield Footer()

    def _protection(self) -> str:
        status = self.tui.controller.vault_status()
        if status is None:
            return ""
        rows = protection_lines(status.policy)
        text = "   ".join(f"{caption}: {value}" for caption, value in rows)
        return f"{text}\nChange these in the desktop app or with oyster vault split/key-file/totp."

    def on_mount(self) -> None:
        if self.tui.controller.has_vault():
            self.query_one("#entries", DataTable).add_columns(*_COLUMNS)

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        await self.run_action(event.button.id or "")

    def action_create(self) -> None:
        try:
            passphrase = self.query_one(PassphraseFields).value()
        except InputError as exc:
            self.notify(str(exc), severity="error")
            return

        def created(sealed: list[str]) -> None:
            self.notify(f"Vault created; sealed: {', '.join(sealed) or 'nothing'}")
            self.app.switch_screen(VaultScreen())

        self.tui.attempt(lambda: self.tui.controller.create_vault(passphrase), created)

    def action_unlock(self) -> None:
        if self.tui.controller.has_vault():
            self.tui.attempt(self.tui.controller.vault_view, self.show)

    def show(self, view: VaultView) -> None:
        table = self.query_one("#entries", DataTable)
        table.clear()
        for name, entry in sorted(view.entries.items()):
            table.add_row(name, entry.kind.value, str(entry.size), entry.created_at[:10])
        sealed = ", ".join(view.sealed) or "none"
        text = f"{len(view.entries)} entries · AES-256-GCM · sealed CA keys: {sealed}"
        self.query_one("#status", Static).update(text)

    def action_check(self) -> None:
        def done(problems: list[str]) -> None:
            text = "\n".join(problems) or "Every entry decrypted and matched its checksum"
            self.notify(text, severity="error" if problems else "information", timeout=8)

        if self.tui.controller.has_vault():
            self.tui.attempt(self.tui.controller.vault_check, done)

    def action_seal_roots(self) -> None:
        def done(sealed: list[str]) -> None:
            self.notify(f"Sealed: {', '.join(sealed)}" if sealed else "No unsealed root keys")
            self.action_unlock()

        if self.tui.controller.has_vault():
            self.tui.attempt(self.tui.controller.seal_all_roots, done)
