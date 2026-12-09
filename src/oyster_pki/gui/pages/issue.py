from __future__ import annotations

from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.algorithms import HASH_RATINGS, KEY_RATINGS, P12_RATINGS
from oyster_pki.domain.constants import PQ_ALGOS, CertRole
from oyster_pki.facade.controller import IssueForm, IssueResult
from oyster_pki.features.config.config import Value
from oyster_pki.features.leaf.service import LeafPlan
from oyster_pki.gui.recommended import (
    P12_DEFAULT,
    ROLE_DEFAULT,
    ROLE_DEFAULT_KEY,
    tag_leaf,
)
from oyster_pki.gui.text import export_text, plan_text
from oyster_pki.gui.theme import SPACE_XL, SPACE_XXL, mono_font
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
    make_selectable,
    rated_combo,
    secret_edit,
    selected,
)

_ORDERED_KEYS = {k: v for k, v in KEY_RATINGS.items() if k not in PQ_ALGOS} | {
    k: v for k, v in KEY_RATINGS.items() if k in PQ_ALGOS
}
_NAMES_HINT = {
    CertRole.SERVER: ("Names", "api.acme.lan 10.0.0.5   (first = common name)", "names_server"),
    CertRole.CLIENT: ("Identity", "alice@acme.lan", "names_client"),
}


class IssuePage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.kind = CertRole.SERVER
        self.server_radio = QRadioButton("Server (TLS)")
        self.client_radio = QRadioButton("Client (mTLS)")
        self.names = QLineEdit()
        self.issuer = combo([], "(automatic)")
        self.preset = combo([], "(none)")
        self.key = rated_combo(_ORDERED_KEYS, ROLE_DEFAULT_KEY)
        self.hash = rated_combo(HASH_RATINGS, ROLE_DEFAULT)
        self.days = days_box()
        self.p12 = rated_combo(P12_RATINGS, P12_DEFAULT)
        self.password = secret_edit("(generate a strong one)")
        self.pq_kex = QCheckBox("Hybrid quantum-safe key exchange in INSTALL.md")
        self.summary = make_selectable(QLabel(""))
        self.summary.setFont(mono_font())
        self.summary.setWordWrap(True)
        self._build()

    def _kind_row(self) -> QWidget:
        self.server_radio.setChecked(True)
        group = QButtonGroup(self)
        group.addButton(self.server_radio)
        group.addButton(self.client_radio)
        self.server_radio.toggled.connect(lambda _: self._kind_changed())
        kinds = QWidget()
        layout = QHBoxLayout(kinds)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_XL)
        layout.addWidget(self.server_radio)
        layout.addWidget(self.client_radio)
        layout.addStretch(1)
        return kinds

    def _build(self) -> None:
        dialogs = self.shell.dialogs
        form = form_layout()
        form.addRow("Kind", self._kind_row())
        self.names_row = add_row(form, "Names", self.names, "names_server", dialogs)
        add_row(form, "Issuing CA", self.issuer, "issuer", dialogs)
        add_row(form, "Preset", self.preset, "preset", dialogs)
        add_row(form, "Key algorithm", self.key, "key", dialogs)
        add_row(form, "Signature hash", self.hash, "hash", dialogs)
        add_row(form, "Validity (days)", self.days, "days", dialogs)
        self.client_rows = [
            add_row(form, "Bundle format", self.p12, "p12", dialogs),
            add_row(form, "Bundle password", self.password, "bundle_password", dialogs),
        ]
        self.server_rows = [add_row(form, "", self.pq_kex, "pq_kex", dialogs)]
        self.form = form
        self._place()

    def _place(self) -> None:
        body = QWidget()
        body.setLayout(self.form)
        preview = button("Preview")
        preview.clicked.connect(self.preview)
        issue = button("Issue certificate", "primary")
        issue.clicked.connect(self.issue)
        self.names.returnPressed.connect(self.preview)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(SPACE_XXL, SPACE_XXL, SPACE_XXL, SPACE_XXL)
        subtitle = "Issue a TLS server certificate or an mTLS client bundle in one step."
        layout.addWidget(header("Issue certificate", subtitle, "new_server", self.shell.dialogs))
        layout.addWidget(card(body, button_row(preview, issue)))
        self.summary_card = card(self.summary, grow=self.summary)
        self.summary_card.setVisible(False)
        layout.addWidget(self.summary_card)
        layout.addStretch(1)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(centered(content))

    def _kind_changed(self) -> None:
        self.kind = CertRole.SERVER if self.server_radio.isChecked() else CertRole.CLIENT
        caption, hint, _ = _NAMES_HINT[self.kind]
        self.names.setPlaceholderText(hint)
        caption_label = self.form.labelForField(self.names_row)
        if isinstance(caption_label, QLabel):
            caption_label.setText(caption)
        for row in self.client_rows:
            self.form.setRowVisible(row, self.kind == CertRole.CLIENT)
        for row in self.server_rows:
            self.form.setRowVisible(row, self.kind == CertRole.SERVER)
        tag_leaf(self.key, self.hash, self.days, self.p12, self.kind)
        self._fill_choices()
        self._set_summary("")

    def set_kind(self, kind: CertRole) -> None:
        (self.server_radio if kind == CertRole.SERVER else self.client_radio).setChecked(True)
        self._kind_changed()

    def refresh(self) -> None:
        self._kind_changed()
        self.names.setFocus()

    def _fill_choices(self) -> None:
        controller = self.shell.controller
        self.issuer.clear()
        self.issuer.addItem("(automatic)", None)
        for text, slug in controller.issuer_choices(self.kind):
            self.issuer.addItem(text, slug)
        self.preset.clear()
        self.preset.addItem("(none)", None)
        for name in controller.presets():
            self.preset.addItem(name, name)

    def form_values(self) -> IssueForm:
        is_client = self.kind == CertRole.CLIENT
        flags: dict[str, Value | None] = {
            "key": selected(self.key),
            "hash": selected(self.hash),
            "days": self.days.value() or None,
            "issuer": selected(self.issuer),
            "p12": selected(self.p12) if is_client else None,
        }
        password = self.password.text() if is_client else ""
        pq_kex = not is_client and self.pq_kex.isChecked()
        names = self.names.text().split()
        return IssueForm(self.kind, names, flags, selected(self.preset), pq_kex, password or None)

    def preview(self) -> None:
        form = self.form_values()
        self.shell.runner.run(lambda: self.shell.controller.plan(form), self.show_plan)

    def show_plan(self, plan: LeafPlan) -> None:
        self._set_summary(plan_text(plan))

    def _set_summary(self, text: str) -> None:
        self.summary.setText(text)
        self.summary_card.setVisible(bool(text))

    def issue(self) -> None:
        form = self.form_values()
        self.shell.runner.run(lambda: self.shell.controller.issue(form), self._issued)

    def _issued(self, result: IssueResult) -> None:
        self.names.clear()
        self.password.clear()
        self._set_summary("")
        self.shell.refresh_all()
        body = export_text(result.export, result.plan.warnings)
        self.shell.dialogs.result("Certificate issued", body, result.export.password)
