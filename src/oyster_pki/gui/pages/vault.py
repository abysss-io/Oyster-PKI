from __future__ import annotations

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from oyster_pki.facade.vault_actions import VaultStatus, VaultView
from oyster_pki.gui.constants import Page
from oyster_pki.gui.copy_support import enable_copy
from oyster_pki.gui.icons import icon
from oyster_pki.gui.pages.vault_actions import VaultCommands
from oyster_pki.gui.pages.vault_empty import EmptyState
from oyster_pki.gui.text import entry_row, vault_facts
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

COLUMNS = ["Name", "Kind", "Size", "Added", "Origin"]
_TOOLBAR = (
    (("unlock", "Unlock", "primary"),),
    (("add_file", "Add file…", ""), ("add_secret", "Add secret…", "")),
    (("extract", "Extract…", ""), ("copy", "Copy secret", ""), ("remove", "Remove…", "danger")),
    (("check", "Check", ""), ("seal_roots", "Seal roots", "")),
)
_TOOLTIPS = {
    "check": "Decrypt and checksum every entry; report tampering or missing objects",
    "seal_roots": "Move every root CA key that is still on disk into the vault",
}
TABLE_MIN_HEIGHT = 160
_EMPTY_STATES = {
    "no_vault": (
        "No vault yet",
        "Create an encrypted vault to seal root CA keys, bundles, password sheets and tokens.",
        "Create vault",
    ),
    "locked": (
        "The vault is locked",
        "Unlock it to list and manage its entries.",
        "Unlock",
    ),
    "empty": (
        "No entries yet",
        "Add a file or a text secret and it is stored encrypted.",
        "Add secret…",
    ),
}
_NEEDS_ENTRY = {"extract", "copy", "remove"}
_FACT_KEYS = ("Location", "Created", "Encryption", "Sealed CA keys")


def _entries_table() -> QTableWidget:
    table = QTableWidget(0, len(COLUMNS))
    table.setHorizontalHeaderLabels(COLUMNS)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    header_view = table.horizontalHeader()
    header_view.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    header_view.setStretchLastSection(True)
    enable_copy(table)
    return table


class VaultPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.commands = VaultCommands(shell, self)
        self.unlocked = False
        self.exists = False
        self.facts: dict[str, QLabel] = {key: label("—") for key in _FACT_KEYS}
        self.state = chip("Locked")
        self.table = _entries_table()
        self.table.setMinimumHeight(TABLE_MIN_HEIGHT)
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.empty = EmptyState("vault")
        self.empty.action.clicked.connect(self._empty_action)
        self.entries = QStackedWidget()
        self.entries.addWidget(self.table)
        self.entries.addWidget(self.empty)
        self.settings_button = button("Vault settings", "ghost", "Unlock factors and recovery")
        self.settings_button.setIcon(icon("gear", active_tokens().muted))
        self.settings_button.clicked.connect(lambda: shell.show_page(Page.SETTINGS))
        self.buttons: dict[str, QPushButton] = {}
        self.create_button = button("Create vault", "primary")
        self.create_button.clicked.connect(self.commands.create)
        self._build()

    def _build(self) -> None:
        layout = page_layout(self)
        subtitle = "AES-256-GCM vault for root CA keys, bundles, password sheets and tokens."
        layout.addWidget(header("Vault", subtitle, "vault", self.shell.dialogs))
        overview = facts(self._fact_rows(), columns=2)
        layout.addWidget(card(card_header("Overview", self.state), overview, self.create_button))
        toolbar = self._toolbar()
        entries = card(
            card_header("Entries", self.settings_button), toolbar, self.entries, grow=self.entries
        )
        layout.addWidget(entries, 1)

    def _fact_rows(self) -> list[tuple[str, QWidget]]:
        return [(key, self.facts[key]) for key in _FACT_KEYS]

    def _toolbar(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, SPACE_S)
        row.setSpacing(SPACE_S)
        for group in _TOOLBAR:
            for key, text, variant in group:
                self.buttons[key] = button(text, variant, _TOOLTIPS.get(key, ""))
                self.buttons[key].clicked.connect(getattr(self.commands, key))
                row.addWidget(self.buttons[key])
            row.addSpacing(SPACE_M)
        row.addStretch(1)
        return bar

    def refresh(self) -> None:
        status = self.shell.controller.vault_status()
        exists = self.exists = status is not None
        self._show_status(status)
        self.create_button.setVisible(not exists)
        if not exists:
            self.unlocked = False
            self.table.setRowCount(0)
        self._show_entries_or_empty()
        self._update_buttons()

    def _empty_state(self) -> str:
        if not self.exists:
            return "no_vault"
        if not self.unlocked:
            return "locked"
        return "empty"

    def _show_entries_or_empty(self) -> None:
        showing_table = self.exists and self.unlocked and self.table.rowCount() > 0
        self.entries.setCurrentWidget(self.table if showing_table else self.empty)
        if not showing_table:
            self.empty.show_message(*_EMPTY_STATES[self._empty_state()])

    def _empty_action(self) -> None:
        actions = {
            "no_vault": self.commands.create,
            "locked": self.commands.unlock,
            "empty": self.commands.add_secret,
        }
        actions[self._empty_state()]()

    def _show_status(self, status: VaultStatus | None) -> None:
        values = vault_facts(status)
        for key in _FACT_KEYS:
            self.facts[key].setText(values.get(key, "—"))
        if status is None:
            set_chip(self.state, "No vault", "warning")
        else:
            set_chip(
                self.state, *(("Unlocked", "success") if self.unlocked else ("Locked", "muted"))
            )

    def status_text(self) -> str:
        return "\n".join(f"{key} {self.facts[key].text()}" for key in _FACT_KEYS)

    def show_entries(self, view: VaultView) -> None:
        self.unlocked = True
        self.table.setRowCount(len(view.entries))
        for row, (name, entry) in enumerate(sorted(view.entries.items())):
            for column, text in enumerate(entry_row(name, entry)):
                self.table.setItem(row, column, QTableWidgetItem(text))
        self.refresh()

    def lock(self) -> None:
        self.unlocked = False
        self.table.setRowCount(0)
        self.refresh()

    def selected_entry(self) -> str | None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.table.item(rows[0].row(), 0)
        return item.text() if item else None

    def _update_buttons(self) -> None:
        exists = self.exists
        has_entry = self.selected_entry() is not None
        for key, widget in self.buttons.items():
            needs_unlock = key != "unlock" and not self.unlocked
            ready = exists and not needs_unlock
            widget.setEnabled(ready and (has_entry or key not in _NEEDS_ENTRY))
