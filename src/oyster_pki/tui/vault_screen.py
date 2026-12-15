from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Input, Select, Static

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.journal import JournalEvent
from oyster_pki.domain.records import Record
from oyster_pki.facade.describe import protection_lines
from oyster_pki.facade.vault_actions import VaultView
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.tui.modals import MessageModal
from oyster_pki.tui.path_modal import FieldsModal, TextField
from oyster_pki.tui.record_modals import NewVaultModal, RecordFormModal, RecordModal, Tools
from oyster_pki.tui.widgets import AppHeader, HelpButton, PassphraseFields, with_help

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp

_COLUMNS = ("name", "kind", "username", "url", "changed")
JOURNAL_LINES = 40
BACKUP_HINT = "The copy stays encrypted; it opens only with this vault's passphrase and factors."
RESTORE_HINT = "The backup becomes a new vault; an existing vault is never replaced."
RESTORE_AS = "restore as (empty: the name in the backup)"
_LOCKED_TEXT = "Vault locked. Press u (or Unlock) and enter what it needs to open."
_EMPTY_TEXT = "No vault yet. Choose a vault passphrase to create one; root keys are sealed into it."


class VaultScreen(Screen[None]):
    HELP_TOPIC = "vault"
    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("u", "unlock", "Unlock"),
        Binding("k", "check", "Check"),
        Binding("s", "seal_roots", "Seal roots"),
        Binding("a", "add_record", "New record"),
        Binding("n", "new_vault", "New vault"),
        Binding("j", "journal", "Journal"),
        Binding("b", "backup", "Back up"),
        Binding("r", "restore", "Restore"),
    ]
    view: VaultView | None = None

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
            names = self.tui.controller.vaults()
            if names:
                yield Select(
                    [(n, n) for n in names],
                    value=self.tui.controller.vault_name if exists else names[0],
                    allow_blank=False,
                    id="vault_select",
                )
            yield Static(_LOCKED_TEXT if exists else _EMPTY_TEXT, id="status", classes="dim")
            if exists:
                yield Static(self._protection(), id="protection", markup=False)
            if exists:
                yield Input(placeholder="Search names, users, URLs and tags", id="search")
                yield DataTable(id="entries", cursor_type="row", zebra_stripes=True)
                with Horizontal(classes="actions"):
                    yield with_help(Button("Unlock [u]", id="unlock", variant="primary"), "vault")
                    yield Button("New record [a]", id="add_record")
                    yield Button("New vault [n]", id="new_vault")
                    yield Button("Journal [j]", id="journal")
                    yield Button("Back up [b]", id="backup")
                    yield with_help(Button("Check [k]", id="check"), "vault_check")
                    yield with_help(Button("Seal root keys [s]", id="seal_roots"), "vault_seal")
            else:
                yield PassphraseFields("Vault passphrase (min 12 characters)", "vault_passphrase")
                with Horizontal(classes="actions"):
                    yield Button("Create vault", variant="primary", id="create")
                    yield Button("Restore backup [r]", id="restore")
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
        self.view = view
        self._fill(self.query_one("#search", Input).value)
        sealed = ", ".join(view.sealed) or "none"
        name = self.tui.controller.vault_name
        text = f"vault {name} · {len(view.entries)} entries · sealed CA keys: {sealed}"
        self.query_one("#status", Static).update(text)

    def _fill(self, query: str) -> None:
        table = self.query_one("#entries", DataTable)
        table.clear()
        if self.view is None:
            return
        entries = self.view.entries
        for name in self.tui.controller.match_entries(entries, query):
            entry = entries[name]
            info = entry.info
            user, url = (info.username, info.url) if info else ("", "")
            changed = (entry.updated_at or entry.created_at)[:10]
            table.add_row(name, entry.kind.value, user, url, changed, key=name)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "search":
            self._fill(event.value)

    def on_select_changed(self, event: Select.Changed) -> None:
        chosen = str(event.value)
        if event.select.id == "vault_select" and chosen != self.tui.controller.vault_name:
            self.tui.controller.select_vault(chosen)
            self.app.switch_screen(VaultScreen())

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        name = str(event.row_key.value)
        entry = self.view.entries.get(name) if self.view else None
        if entry is None or entry.kind != VaultEntryKind.RECORD:
            return
        controller = self.tui.controller

        def shown(record: Record) -> None:
            def closed(answer: str | None) -> None:
                if answer == "edit":
                    self._edit(name, record)

            self.app.push_screen(RecordModal(name, record, controller.otp_for), closed)

        self.tui.attempt(lambda: controller.record(name), shown)

    def _tools(self) -> Tools:
        c = self.tui.controller
        return c.generate_password, c.password_strength, c.check_record

    def _edit(self, name: str, record: Record | None) -> None:
        def saved(form: RecordForm | None) -> None:
            if form is not None:
                self.tui.attempt(
                    lambda: self.tui.controller.save_record_form(form),
                    lambda _: self._saved(form.name),
                )

        self.app.push_screen(RecordFormModal(name, record, self._tools()), saved)

    def _saved(self, name: str) -> None:
        self.notify(f"Saved {name}")
        self.action_unlock()

    def action_add_record(self) -> None:
        if self.tui.controller.has_vault():
            self._edit("", None)

    def action_new_vault(self) -> None:
        def chosen(answer: tuple[str, str] | None) -> None:
            if answer is None:
                return

            def made(name: str) -> None:
                self.notify(f"Vault {name} created")
                self.app.switch_screen(VaultScreen())

            self.tui.attempt(lambda: self.tui.controller.create_named_vault(*answer), made)

        self.app.push_screen(NewVaultModal(), chosen)

    def action_backup(self) -> None:
        if self.tui.controller.has_vault():
            field = TextField("dest", "folder or .tar file", str(Path.home()))
            modal = FieldsModal("Back up vault", BACKUP_HINT, (field,), "Back up")
            self.app.push_screen(modal, self._backup)

    def _backup(self, answer: dict[str, str] | None) -> None:
        if not answer or not answer["dest"]:
            return
        dest = Path(answer["dest"]).expanduser()
        self.tui.attempt(
            lambda: self.tui.controller.vault_backup(dest),
            lambda info: self.notify(f"Backed up to {info.path}", timeout=10),
        )

    def action_restore(self) -> None:
        fields = (TextField("source", "backup .tar file"), TextField("name", RESTORE_AS))
        modal = FieldsModal("Restore vault", RESTORE_HINT, fields, "Restore")
        self.app.push_screen(modal, self._restore)

    def _restore(self, answer: dict[str, str] | None) -> None:
        if not answer or not answer["source"]:
            return
        source, name = Path(answer["source"]).expanduser(), answer["name"] or None
        self.tui.attempt(lambda: self.tui.controller.vault_restore(source, name), self._restored)

    def _restored(self, name: str) -> None:
        self.notify(f"Vault {name} restored")
        self.app.switch_screen(VaultScreen())

    def action_journal(self) -> None:
        def show(events: list[JournalEvent]) -> None:
            lines = [
                f"{e.at[:19]}  {e.action.value:<10} {e.entry}  {e.detail}"
                for e in events[:JOURNAL_LINES]
            ]
            body = "\n".join(lines) or "No changes recorded yet"
            self.app.push_screen(MessageModal(f"Journal · {self.tui.controller.vault_name}", body))

        if self.tui.controller.has_vault():
            self.tui.attempt(self.tui.controller.vault_journal, show)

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
