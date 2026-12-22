from __future__ import annotations

from PySide6.QtGui import QAction
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QStackedWidget, QTableWidget, QWidget

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.facade.vault_actions import VaultView
from oyster_pki.gui.menus import MenuItem, menu_button
from oyster_pki.gui.pages.record_actions import RecordCommands
from oyster_pki.gui.pages.vault_actions import VaultCommands
from oyster_pki.gui.pages.vault_browser import EntryBrowser
from oyster_pki.gui.pages.vault_detail import DetailActions, EntryDetail
from oyster_pki.gui.pages.vault_empty import EmptyState
from oyster_pki.gui.pages.vault_overview import VaultOverview
from oyster_pki.gui.theme import SPACE_S
from oyster_pki.gui.widgets import BasePage, Shell, button, card, header, label, page_layout

SUBTITLE = "Encrypted vaults for root CA keys, passwords, files and tokens."
_EMPTY_STATES = {
    "no_vault": (
        "No vault yet",
        "Create an encrypted vault for root CA keys, passwords, files and tokens.",
        "Create vault",
        "Restore…",
    ),
    "locked": ("The vault is locked", "Unlock it to list and manage its entries.", "Unlock"),
    "empty": (
        "No entries yet",
        "Add a record, a file or a text secret and it is stored encrypted.",
        "New record…",
    ),
}
_ENTRY_BUTTONS = (
    ("edit", "Edit…", "", "Edit this record (double-click works too)"),
    ("copy", "Copy", "", "Copy the secret; the clipboard is cleared after 45 seconds"),
    ("extract", "Extract…", "", "Decrypt this entry to an owner-only file"),
    ("remove", "Remove…", "danger", "Delete this entry and overwrite its ciphertext"),
)
_ONLY_FOR = {"edit": VaultEntryKind.RECORD, "copy": VaultEntryKind.SECRET}


class VaultPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.commands = VaultCommands(shell, self)
        self.records = RecordCommands(shell, self)
        self.unlocked = False
        self.exists = False
        self.overview = VaultOverview(shell, self.commands)
        self.buttons = self._entry_buttons()
        self.detail = EntryDetail(self._detail_actions(), self.buttons)
        self.browser = EntryBrowser(shell.controller.match_entries, self.detail)
        self.browser.selection_changed.connect(self._selection)
        self.browser.activated.connect(self.records.edit_record)
        self.empty = EmptyState("vault")
        self.empty.action.clicked.connect(self._empty_action)
        self.empty.secondary.clicked.connect(self.commands.restore)
        self.count = label("", "muted", selectable=False)
        self.menu_actions: dict[str, QAction] = dict(self.overview.menu_actions)
        self.toolbar = self._toolbar()
        self.entries = QStackedWidget()
        self.entries.addWidget(self.browser)
        self.entries.addWidget(self.empty)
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

    def _entry_buttons(self) -> dict[str, QPushButton]:
        handlers = {
            "edit": self.records.edit_record,
            "copy": self.commands.copy,
            "extract": self.commands.extract,
            "remove": self.commands.remove,
        }
        made = {key: button(text, variant, tip) for key, text, variant, tip in _ENTRY_BUTTONS}
        for key, item in made.items():
            item.clicked.connect(handlers[key])
        return made

    def _toolbar(self) -> QWidget:
        run = self.commands
        self.new_button = button(
            "New record…", "primary", "A login: username, password, URL, notes, tags, files"
        )
        self.new_button.clicked.connect(self.records.new_record)
        add, add_actions = menu_button(
            "Add",
            (
                MenuItem("add_file", "File…", "Encrypt a file into this vault", run.add_file),
                MenuItem("add_secret", "Text secret…", "Store a token or password", run.add_secret),
            ),
        )
        more, more_actions = menu_button(
            "More",
            (
                MenuItem("check", "Check integrity", "Decrypt and verify every entry", run.check),
                MenuItem("journal", "Journal", "The encrypted log of every change", run.journal),
                MenuItem(
                    "seal_roots",
                    "Seal root CA keys",
                    "Move every root CA key that is still on disk into this vault",
                    run.seal_roots,
                    True,
                ),
            ),
        )
        self.menu_actions |= add_actions | more_actions
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACE_S)
        row.addWidget(label("Entries", "heading", selectable=False))
        row.addWidget(self.count, 1)
        for item in (more, add, self.new_button):
            row.addWidget(item)
        return bar

    def _build(self) -> None:
        layout = page_layout(self)
        layout.addWidget(header("Vault", SUBTITLE, "vault", self.shell.dialogs))
        layout.addWidget(self.overview)
        layout.addWidget(card(self.toolbar, self.entries, grow=self.entries), 1)

    def refresh(self) -> None:
        controller = self.shell.controller
        names = controller.vaults()
        self.exists = controller.vault_status() is not None
        if not self.exists:
            self.unlocked = False
            self.reset_entries()
        self.overview.show_vaults(names, controller.vault_name)
        self.overview.show_state(self.unlocked)
        self.overview.setVisible(bool(names))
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
        open_ = self.exists and self.unlocked
        total = self.browser.count()
        self.toolbar.setVisible(open_)
        self.count.setText(str(total) if total else "")
        self.entries.setCurrentWidget(self.browser if open_ and total else self.empty)
        self.empty.show_message(*_EMPTY_STATES[self._empty_state()])

    def _empty_action(self) -> None:
        actions = {
            "no_vault": self.commands.create,
            "locked": self.commands.unlock,
            "empty": self.records.new_record,
        }
        actions[self._empty_state()]()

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
        if self.shell.runner.busy or not self.unlocked:
            # Never leave another entry's details next to buttons that act on this selection.
            self.detail.clear()
            return
        self.records.show_selected()

    def _update_buttons(self) -> None:
        name = self.selected_entry()
        entry = self.browser.entry(name) if name else None
        for key, widget in self.buttons.items():
            fits = entry is not None and _ONLY_FOR.get(key, entry.kind) == entry.kind
            widget.setEnabled(self.unlocked and fits)
            widget.setVisible(fits)
