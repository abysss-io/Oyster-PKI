from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QScrollArea, QVBoxLayout, QWidget

from oyster_pki.gui.pages.appearance import AppearanceSection
from oyster_pki.gui.pages.vault_security import SecurityPanel
from oyster_pki.gui.theme import SPACE_L
from oyster_pki.gui.widgets import (
    BasePage,
    Shell,
    card,
    card_header,
    chip,
    header,
    label,
    page_layout,
)

SETTINGS_SUBTITLE = "Application and vault settings."
NO_VAULT_HINT = "There is no vault yet. Create it on the Vault page to configure how it unlocks."


class SettingsPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.security = SecurityPanel(shell)
        self.no_vault = label(NO_VAULT_HINT, "muted")
        self.vault_chip = chip("default", "muted")
        self.sections = QVBoxLayout()
        self.sections.setSpacing(SPACE_L)
        self.sections.setContentsMargins(0, 0, 0, 0)
        self._build()

    def _build(self) -> None:
        layout = page_layout(self)
        layout.addWidget(header("Settings", SETTINGS_SUBTITLE, "settings", self.shell.dialogs))
        body = QWidget()
        column = QVBoxLayout(body)
        column.setContentsMargins(0, 0, 0, 0)
        column.addLayout(self.sections)
        column.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(body)
        layout.addWidget(scroll, 1)
        self.add_section(AppearanceSection(self.shell))
        title = card_header("Vault security", self.vault_chip)
        self.add_section(card(title, self.no_vault, self.security))

    def add_section(self, widget: QWidget, first: bool = False) -> None:
        self.sections.insertWidget(0 if first else self.sections.count(), widget)

    def refresh(self) -> None:
        status = self.shell.controller.vault_status()
        self.vault_chip.setText(f"vault {self.shell.controller.vault_name}")
        self.vault_chip.setToolTip("Choose another vault on the Vault page")
        self.no_vault.setVisible(status is None)
        self.security.show_policy(status.policy if status else None)
