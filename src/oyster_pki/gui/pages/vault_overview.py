from __future__ import annotations

from PySide6.QtWidgets import QComboBox, QFrame, QHBoxLayout

from oyster_pki.gui.constants import Page
from oyster_pki.gui.menus import MenuItem, menu_button
from oyster_pki.gui.pages.vault_actions import VaultCommands
from oyster_pki.gui.theme import SPACE_L, SPACE_M, active_tokens
from oyster_pki.gui.widgets import Shell, button, chip, icon_label, set_chip

PICKER_MIN_WIDTH = 160
PICKER_MAX_WIDTH = 320
VAULT_ICON_SIZE = 24


class VaultOverview(QFrame):
    """One compact row: which vault, its state, and what can be done to it as a whole."""

    def __init__(self, shell: Shell, commands: VaultCommands) -> None:
        super().__init__()
        self.setProperty("role", "card")
        self.commands = commands
        self.state = chip("Locked")
        self.picker = QComboBox()
        self.picker.setAccessibleName("Vault")
        self.picker.setMinimumWidth(PICKER_MIN_WIDTH)
        self.picker.setMaximumWidth(PICKER_MAX_WIDTH)
        self.picker.activated.connect(lambda _: commands.select_vault(self.picker.currentText()))
        self.details = button("Details", "ghost", "Location, creation date, cipher and sealed keys")
        self.details.clicked.connect(commands.show_facts)
        self.manage, self.menu_actions = menu_button("Manage", self._items(shell))
        self._build()

    def _items(self, shell: Shell) -> tuple[MenuItem, ...]:
        run = self.commands
        return (
            MenuItem("new_vault", "New vault…", "Another vault, own passphrase", run.new_vault),
            MenuItem("backup", "Back up…", "One encrypted file", run.backup, True),
            MenuItem("restore", "Restore…", "Restore a backup as a new vault", run.restore),
            MenuItem(
                "settings",
                "Unlock factors…",
                "Passphrase, split, key file, 2FA",
                lambda: shell.show_page(Page.SETTINGS),
                True,
            ),
            MenuItem("delete_vault", "Delete vault…", "Shred this vault", run.delete_vault, True),
        )

    def _build(self) -> None:
        row = QHBoxLayout(self)
        row.setContentsMargins(SPACE_L, SPACE_M, SPACE_L, SPACE_M)
        row.setSpacing(SPACE_M)
        row.addWidget(icon_label("vault", active_tokens().accent, VAULT_ICON_SIZE))
        row.addWidget(self.picker, 1)
        row.addWidget(self.state)
        row.addStretch(1)
        row.addWidget(self.details)
        row.addWidget(self.manage)

    def show_vaults(self, names: list[str], current: str) -> None:
        self.picker.blockSignals(True)
        self.picker.clear()
        self.picker.addItems(names)
        self.picker.setCurrentText(current)
        self.picker.blockSignals(False)

    def show_state(self, unlocked: bool) -> None:
        text, kind = ("Unlocked", "success") if unlocked else ("Locked", "muted")
        set_chip(self.state, text, kind)
