from __future__ import annotations

from PySide6.QtWidgets import QLineEdit, QVBoxLayout, QWidget

from oyster_pki.domain.constants import Profile
from oyster_pki.domain.errors import InputError
from oyster_pki.features.ca.bootstrap import InitOptions
from oyster_pki.gui.theme import SPACE_XXL
from oyster_pki.gui.widgets import (
    BasePage,
    Shell,
    add_row,
    button,
    button_row,
    card,
    centered,
    combo,
    form_layout,
    header,
    label,
    secret_edit,
    selected,
    split_list,
)

PROFILES = [
    ("Classical (ECDSA / RSA): works everywhere", Profile.CLASSICAL.value),
    ("Quantum-safe (ML-DSA): needs OpenSSL 3.5+ on servers", Profile.PQ.value),
    ("Both: two hierarchies side by side", Profile.BOTH.value),
]


class SetupPage(BasePage):
    """First run: create the workspace, the CA hierarchy and the vault."""

    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.organization = QLineEdit()
        self.organization.setPlaceholderText("Acme")
        self.country = QLineEdit()
        self.country.setMaxLength(2)
        self.country.setPlaceholderText("DE (optional)")
        self.profile = combo(PROFILES)
        self.domains = QLineEdit()
        self.domains.setPlaceholderText("acme.lan, corp.example (optional)")
        self.passphrase = secret_edit("at least 12 characters")
        self.confirm = secret_edit("repeat")
        self.vault_passphrase = secret_edit("empty = reuse the CA passphrase")
        self.vault_confirm = secret_edit("repeat")
        self.location = label("", "muted")
        self.create_button = button("Create certificate authority", "primary")
        self.create_button.clicked.connect(self.submit)
        self._layout()

    def _form(self) -> QWidget:
        dialogs = self.shell.dialogs
        form = form_layout()
        add_row(form, "Organization", self.organization, "organization", dialogs)
        add_row(form, "Country", self.country, "country", dialogs)
        add_row(form, "Profile", self.profile, "profile", dialogs)
        add_row(form, "Domain restriction", self.domains, "domain", dialogs)
        add_row(form, "CA passphrase", self.passphrase, "ca_passphrase", dialogs)
        add_row(form, "Repeat", self.confirm, "ca_passphrase", dialogs)
        add_row(form, "Vault passphrase", self.vault_passphrase, "vault_passphrase", dialogs)
        add_row(form, "Repeat", self.vault_confirm, "vault_passphrase", dialogs)
        body = QWidget()
        body.setLayout(form)
        return body

    def _layout(self) -> None:
        body = self._form()
        intro = "One-time setup: root → intermediate → server CA + client CA, root key sealed."
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(SPACE_XXL, SPACE_XXL, SPACE_XXL, SPACE_XXL)
        layout.addWidget(header("Set up your PKI", intro, "home", self.shell.dialogs))
        layout.addWidget(card(body, self.location, button_row(self.create_button)))
        layout.addStretch(1)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(centered(content))

    def refresh(self) -> None:
        self.location.setText(f"Workspace: {self.shell.controller.root}")
        self.organization.setFocus()

    def options(self) -> InitOptions:
        if self.passphrase.text() != self.confirm.text():
            raise InputError("The CA passphrases don't match")
        if self.vault_passphrase.text() != self.vault_confirm.text():
            raise InputError("The vault passphrases don't match")
        return InitOptions(
            organization=self.organization.text().strip(),
            country=self.country.text().strip().upper() or None,
            profile=Profile(selected(self.profile) or Profile.CLASSICAL.value),
            permitted_domains=split_list(self.domains.text()),
        )

    def submit(self) -> None:
        try:
            opts = self.options()
        except (InputError, ValueError) as exc:
            self.shell.dialogs.error(str(exc))
            return
        controller = self.shell.controller
        secret, vault_secret = self.passphrase.text(), self.vault_passphrase.text()
        self.shell.runner.run(lambda: controller.initialize(opts, secret, vault_secret), self._done)

    def _done(self, count: object) -> None:
        for edit in (self.passphrase, self.confirm, self.vault_passphrase, self.vault_confirm):
            edit.clear()
        self.shell.notify(f"Created {count} CA certificates; root key sealed in the vault")
        self.shell.workspace_ready()
