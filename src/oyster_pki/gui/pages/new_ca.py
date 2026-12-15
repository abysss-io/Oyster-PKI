from __future__ import annotations

from PySide6.QtWidgets import QLineEdit, QSpinBox, QVBoxLayout, QWidget

from oyster_pki.domain.algorithms import HASH_RATINGS, KEY_RATINGS
from oyster_pki.domain.constants import CertRole, HashAlgo, KeyAlgo, Profile
from oyster_pki.domain.errors import InputError
from oyster_pki.facade.ca_actions import CA_KINDS, HIERARCHY, CAForm
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.gui.constants import PATH_LEN_MAX
from oyster_pki.gui.pages.setup import PROFILES
from oyster_pki.gui.recommended import ROLE_DEFAULT, ROLE_DEFAULT_KEY, tag_recommended, tag_role
from oyster_pki.gui.text import outcomes_text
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
    days_box,
    form_layout,
    header,
    rated_combo,
    secret_edit,
    select_value,
    selected,
    split_list,
)

_SUB_CA_ROLES = (CertRole.INTERMEDIATE, CertRole.ISSUING_SERVER, CertRole.ISSUING_CLIENT)


def _path_len_box() -> QSpinBox:
    box = QSpinBox()
    box.setRange(-1, PATH_LEN_MAX)
    box.setSpecialValueText(ROLE_DEFAULT)
    box.setValue(-1)
    return box


class NewCAPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.wanted_parent: str | None = None
        self.kind = combo([(text, value) for value, text in CA_KINDS])
        self.kind.currentIndexChanged.connect(lambda _: self._kind_changed())
        self.name = QLineEdit()
        self.name.setPlaceholderText("Lab")
        self.parent_box = combo([])
        self.profile = combo(PROFILES)
        tag_recommended(self.profile, Profile.CLASSICAL.value)
        self.domains = QLineEdit()
        self.domains.setPlaceholderText("lab.acme.lan (optional)")
        self.key = rated_combo(KEY_RATINGS, ROLE_DEFAULT_KEY)
        self.hash = rated_combo(HASH_RATINGS, ROLE_DEFAULT)
        self.days = days_box()
        self.path_len = _path_len_box()
        self.passphrase = secret_edit()
        self.confirm = secret_edit("repeat")
        self._build()

    def _build(self) -> None:
        dialogs = self.shell.dialogs
        form = form_layout()
        add_row(form, "What to create", self.kind, "ca_kind", dialogs)
        add_row(form, "Name", self.name, "ca_name", dialogs)
        self.rows = {
            "parent": add_row(form, "Parent CA", self.parent_box, "parent", dialogs),
            "profile": add_row(form, "Profile", self.profile, "profile", dialogs),
            "domains": add_row(form, "Restrict to domain", self.domains, "domain", dialogs),
            "key": add_row(form, "Key algorithm", self.key, "key", dialogs),
            "hash": add_row(form, "Signature hash", self.hash, "hash", dialogs),
            "days": add_row(form, "Validity (days)", self.days, "days", dialogs),
            "path_len": add_row(form, "Path length", self.path_len, "path_len", dialogs),
        }
        add_row(form, "Passphrase", self.passphrase, "ca_new_passphrase", dialogs)
        add_row(form, "Repeat", self.confirm, "ca_new_passphrase", dialogs)
        self.form = form
        self._place()

    def _place(self) -> None:
        body = QWidget()
        body.setLayout(self.form)
        create = button("Create", "primary")
        create.clicked.connect(self.submit)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(SPACE_XXL, SPACE_XXL, SPACE_XXL, SPACE_XXL)
        subtitle = "Add a complete hierarchy or a single root, intermediate or issuing CA."
        layout.addWidget(
            header("New certificate authority", subtitle, "new_ca", self.shell.dialogs)
        )
        layout.addWidget(card(body, button_row(create)))
        layout.addStretch(1)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(centered(content))

    def start(self, parent: str | None) -> None:
        self.wanted_parent = parent
        select_value(self.kind, self._kind_for(parent))
        self._kind_changed()

    def _kind_for(self, parent: str | None) -> str:
        for role in _SUB_CA_ROLES:
            slugs = {slug for _, slug in self.shell.controller.parent_choices(role.value)}
            if parent in slugs:
                return role.value
        return HIERARCHY

    def refresh(self) -> None:
        self._kind_changed()

    def _kind_changed(self) -> None:
        kind = selected(self.kind) or HIERARCHY
        single, root = kind != HIERARCHY, kind == CertRole.ROOT.value
        visible = {"parent": single and not root, "profile": not single, "domains": not root}
        for key in ("key", "hash", "days", "path_len"):
            visible[key] = single
        for key, row in self.rows.items():
            self.form.setRowVisible(row, visible[key])
        if single:
            tag_role(self.key, self.hash, self.days, CertRole(kind))
        self.parent_box.clear()
        for text, slug in self.shell.controller.parent_choices(kind):
            self.parent_box.addItem(text, slug)
        select_value(self.parent_box, self.wanted_parent)
        reuse = visible["parent"]
        self.passphrase.setPlaceholderText("blank = reuse the parent's" if reuse else "required")

    def form_values(self) -> CAForm:
        if self.passphrase.text() != self.confirm.text():
            raise InputError("The passphrases don't match")
        key, digest = selected(self.key), selected(self.hash)
        return CAForm(
            kind=selected(self.kind) or HIERARCHY,
            name=self.name.text().strip(),
            passphrase=self.passphrase.text(),
            parent=selected(self.parent_box),
            profile=Profile(selected(self.profile) or Profile.CLASSICAL.value),
            domains=split_list(self.domains.text()),
            key=KeyAlgo(key) if key else None,
            hash=HashAlgo(digest) if digest else None,
            days=self.days.value() or None,
            path_len=None if self.path_len.value() < 0 else self.path_len.value(),
        )

    def submit(self) -> None:
        try:
            form = self.form_values()
        except InputError as exc:
            self.shell.dialogs.error(str(exc))
            return
        controller = self.shell.controller
        self.shell.runner.run(lambda: controller.create_ca(form), self._created)

    def _created(self, outcomes: list[IssueOutcome]) -> None:
        for edit in (self.name, self.passphrase, self.confirm):
            edit.clear()
        self.wanted_parent = None
        self.shell.refresh_all()
        roots = [o.record.slug for o in outcomes if o.record.role == CertRole.ROOT]
        controller = self.shell.controller
        names = controller.vaults()
        into = names[0] if len(names) == 1 else None
        if roots and len(names) > 1:
            question = f"Seal the new root key ({', '.join(roots)}) in which vault?"
            into = self.shell.dialogs.choose("Choose vault", question, names)
        if not roots or into is None:
            self._report(outcomes, [])
            return
        self.shell.runner.run(
            lambda: controller.seal_new_roots(roots, into),
            lambda sealed: self._sealed(outcomes, sealed),
        )

    def _sealed(self, outcomes: list[IssueOutcome], sealed: list[str]) -> None:
        self.shell.refresh_all()
        self._report(outcomes, sealed)

    def _report(self, outcomes: list[IssueOutcome], sealed: list[str]) -> None:
        self.shell.dialogs.result("Certificate authority created", outcomes_text(outcomes, sealed))
