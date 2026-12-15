from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.facade.vault_actions import VaultStatus, VaultView
from oyster_pki.gui.constants import Page
from oyster_pki.gui.icons import icon
from oyster_pki.gui.pages.record_actions import RecordCommands
from oyster_pki.gui.pages.vault_actions import VaultCommands
from oyster_pki.gui.pages.vault_browser import EntryBrowser
from oyster_pki.gui.pages.vault_detail import DetailActions, EntryDetail
from oyster_pki.gui.pages.vault_empty import EmptyState
from oyster_pki.gui.text import vault_facts
from oyster_pki.gui.theme import SPACE_M, SPACE_S, active_tokens
from oyster_pki.gui.widgets import (
    BasePage,
    Shell,
    button,
    card,
    card_header,
    chip,
    facts,
    header,
    label,
    page_layout,
    set_chip,
)

_TOOLBAR = (
    (("unlock", "Unlock", "primary"),),
    (("new_record", "New record…", ""), ("add_file", "Add file…", "")),
    (("add_secret", "Add secret…", ""),),
    (("check", "Check", ""), ("journal", "Journal", ""), ("seal_roots", "Seal roots", "")),
)
_ENTRY_BAR = (
    ("edit", "Edit…", ""),
    ("extract", "Extract…", ""),
    ("copy", "Copy secret", ""),
    ("remove", "Remove…", "danger"),
)
_TOOLTIPS = {
    "new_record": "A login: username, password, URL, notes, tags, fields, one-time code, files",
    "check": "Decrypt and checksum every entry; report tampering or missing objects",
    "journal": "The encrypted log of every change to this vault",
    "seal_roots": "Move every root CA key that is still on disk into this vault",
    "edit": "Edit the selected record (double-click works too)",
}
_EMPTY_STATES = {
    "no_vault": (
        "No vault yet",
        "Create an encrypted vault for root CA keys, passwords, files and tokens.",
        "Create vault",
    ),
    "locked": ("The vault is locked", "Unlock it to list and manage its entries.", "Unlock"),
    "empty": (
        "No entries yet",
        "Add a record, a file or a text secret and it is stored encrypted.",
        "New record…",
    ),
}
_NEEDS_ENTRY = {"extract", "copy", "remove", "edit"}
_FACT_KEYS = ("Location", "Created", "Encryption", "Sealed CA keys")
_RECORD_KEYS = {"new_record": "new_record", "edit": "edit_record"}


class VaultPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.commands = VaultCommands(shell, self)
        self.records = RecordCommands(shell, self)
        self.unlocked = False
        self.exists = False
        self.facts: dict[str, QLabel] = {key: label("-") for key in _FACT_KEYS}
        self.state = chip("Locked")
        self.vault_box = QComboBox()
        self.vault_box.setAccessibleName("Vault")
        self.vault_box.activated.connect(lambda _: self.commands.select_vault(self._picked()))
        self.browser = EntryBrowser(shell.controller.match_entries)
        self.browser.selection_changed.connect(self._selection)
        self.browser.activated.connect(self.records.edit_record)
        self.detail = EntryDetail(self._detail_actions())
        self.empty = EmptyState("vault")
        self.empty.action.clicked.connect(self._empty_action)
        self.buttons: dict[str, QPushButton] = {}
        self.entries = QStackedWidget()
        self.entries.addWidget(self._body())
        self.entries.addWidget(self.empty)
        self.vault_buttons = self._vault_buttons()
        self.create_button = button("Create vault", "primary")
        self.create_button.clicked.connect(self.commands.create)
        self.restore_button = button("Restore…", "", "Restore a vault backup as a new vault")
        self.restore_button.clicked.connect(self.commands.restore)
        self._build()

    @property
    def table(self) -> QTableWidget:
        return self.browser.table

    def _detail_actions(self) -> DetailActions:
        return DetailActions(
            copy=self.records.copy_value,
            open_url=self.records.open_url,
            otp=self.shell.controller.otp_for,
            attachment=self.records.attachment,
            revision=self.records.revision,
        )

    def _vault_buttons(self) -> dict[str, QPushButton]:
        items = {
            "backup": button("Back up…", "", "Copy this vault, still encrypted, into one file"),
            "new_vault": button("New vault…", "", "Another vault with its own passphrase"),
            "delete_vault": button("Delete vault…", "danger", "Shred this vault"),
            "settings": button("Unlock factors", "ghost", "Passphrase, split, key file, 2FA"),
        }
        items["settings"].setIcon(icon("gear", active_tokens().muted))
        items["backup"].clicked.connect(self.commands.backup)
        items["new_vault"].clicked.connect(self.commands.new_vault)
        items["delete_vault"].clicked.connect(self.commands.delete_vault)
        items["settings"].clicked.connect(lambda: self.shell.show_page(Page.SETTINGS))
        return items

    def _body(self) -> QWidget:
        side = QWidget()
        column = QVBoxLayout(side)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE_S)
        column.addWidget(self._bar(_ENTRY_BAR))
        column.addWidget(self.detail, 1)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.browser)
        splitter.addWidget(side)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        return splitter

    def _build(self) -> None:
        layout = page_layout(self)
        subtitle = "Encrypted vaults for root CA keys, passwords, files and tokens."
        layout.addWidget(header("Vault", subtitle, "vault", self.shell.dialogs))
        picker = self._picker()
        overview = facts([(key, self.facts[key]) for key in _FACT_KEYS], columns=2)
        layout.addWidget(card(card_header("Vault", self.state), picker, overview))
        toolbar = self._toolbar()
        entries = card(card_header("Entries"), toolbar, self.entries, grow=self.entries)
        layout.addWidget(entries, 1)

    def _picker(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACE_S)
        row.addWidget(self.vault_box, 1)
        row.addWidget(self.create_button)
        row.addWidget(self.restore_button)
        for widget in self.vault_buttons.values():
            row.addWidget(widget)
        return bar

    def _toolbar(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, SPACE_S)
        row.setSpacing(SPACE_S)
        for group in _TOOLBAR:
            for key, text, variant in group:
                row.addWidget(self._button(key, text, variant))
            row.addSpacing(SPACE_M)
        row.addStretch(1)
        return bar

    def _bar(self, items: tuple[tuple[str, str, str], ...]) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACE_S)
        for key, text, variant in items:
            row.addWidget(self._button(key, text, variant))
        row.addStretch(1)
        return bar

    def _button(self, key: str, text: str, variant: str) -> QPushButton:
        self.buttons[key] = button(text, variant, _TOOLTIPS.get(key, ""))
        target = self.records if key in _RECORD_KEYS else self.commands
        self.buttons[key].clicked.connect(getattr(target, _RECORD_KEYS.get(key, key)))
        return self.buttons[key]

    def _picked(self) -> str:
        return self.vault_box.currentText()

    def refresh(self) -> None:
        controller = self.shell.controller
        names = controller.vaults()
        self.vault_box.blockSignals(True)
        self.vault_box.clear()
        self.vault_box.addItems(names)
        self.vault_box.setCurrentText(controller.vault_name)
        self.vault_box.blockSignals(False)
        status = controller.vault_status()
        self.exists = status is not None
        self._show_status(status)
        self.create_button.setVisible(not names)
        self.vault_box.setVisible(bool(names))
        for widget in self.vault_buttons.values():
            widget.setVisible(bool(names))
        if not self.exists:
            self.unlocked = False
            self.reset_entries()
        self._show_entries_or_empty()
        self._update_buttons()

    def reset_entries(self) -> None:
        self.browser.clear()
        self.detail.clear()

    def _empty_state(self) -> str:
        if not self.exists:
            return "no_vault"
        return "empty" if self.unlocked else "locked"

    def _show_entries_or_empty(self) -> None:
        showing = self.exists and self.unlocked and self.browser.count() > 0
        self.entries.setCurrentIndex(0 if showing else 1)
        if not showing:
            self.empty.show_message(*_EMPTY_STATES[self._empty_state()])

    def _empty_action(self) -> None:
        actions = {
            "no_vault": self.commands.create,
            "locked": self.commands.unlock,
            "empty": self.records.new_record,
        }
        actions[self._empty_state()]()

    def _show_status(self, status: VaultStatus | None) -> None:
        values = vault_facts(status)
        for key in _FACT_KEYS:
            self.facts[key].setText(values.get(key, "-"))
        if status is None:
            set_chip(self.state, "No vault", "warning")
            return
        text, kind = ("Unlocked", "success") if self.unlocked else ("Locked", "muted")
        set_chip(self.state, f"{status.name} · {text}", kind)

    def status_text(self) -> str:
        return "\n".join(f"{key} {self.facts[key].text()}" for key in _FACT_KEYS)

    def show_entries(self, view: VaultView, select: str | None = None) -> None:
        self.unlocked = True
        self.refresh()
        self.browser.set_entries(view.entries, select)
        self._show_entries_or_empty()

    def after_change(self, message: str, select: str) -> None:
        self.shell.notify(message)
        self.shell.runner.run(
            self.shell.controller.vault_view, lambda view: self.show_entries(view, select)
        )

    def lock(self) -> None:
        self.unlocked = False
        self.reset_entries()
        self.refresh()

    def selected_entry(self) -> str | None:
        return self.browser.selected()

    def _selection(self) -> None:
        self._update_buttons()
        if self.unlocked and not self.shell.runner.busy:
            self.records.show_selected()

    def _update_buttons(self) -> None:
        name = self.selected_entry()
        has_entry = name is not None
        for key, widget in self.buttons.items():
            needs_unlock = key != "unlock" and not self.unlocked
            ready = self.exists and not needs_unlock
            widget.setEnabled(ready and (has_entry or key not in _NEEDS_ENTRY))
