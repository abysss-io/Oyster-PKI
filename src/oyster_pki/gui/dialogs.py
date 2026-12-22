from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QWidget,
)

from oyster_pki.domain.constants import MIN_PASSPHRASE_LENGTH
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.domain.records import Record
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.facade.vault_security import FactorAnswer, SplitAnswer
from oyster_pki.features.vault.protection import TotpEnrollment
from oyster_pki.gui.clipboard import copy_secret
from oyster_pki.gui.dialog_parts import FORM_DIALOG_WIDTH, dialog_buttons, dialog_layout
from oyster_pki.gui.factor_dialogs import (
    RecoveryCodesDialog,
    SplitDialog,
    TotpDialog,
    UnlockDialog,
)
from oyster_pki.gui.help_dialog import HelpDialog
from oyster_pki.gui.record_types import RecordTools
from oyster_pki.gui.theme import SPACE_L, SPACE_M, mono_font


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    secret: bool = False
    default: str = ""
    placeholder: str = ""


def _note(text: str, role: str) -> QLabel:
    item = QLabel(text)
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setWordWrap(True)
    item.setProperty("role", role)
    return item


class FormDialog(QDialog):
    def __init__(
        self,
        parent: QWidget | None,
        title: str,
        fields: list[Field],
        note: str,
        problem: str = "",
        ok_text: str = "OK",
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(FORM_DIALOG_WIDTH)
        self.edits: dict[str, QLineEdit] = {}
        layout = dialog_layout(self)
        for text, role in ((problem, "danger"), (note, "muted")):
            if text:
                layout.addWidget(_note(text, role))
        form = QFormLayout()
        form.setHorizontalSpacing(SPACE_L)
        form.setVerticalSpacing(SPACE_M)
        for field in fields:
            form.addRow(field.label, self._edit(field))
        layout.addLayout(form)
        layout.addWidget(dialog_buttons(self, ok_text))

    def _edit(self, field: Field) -> QLineEdit:
        edit = QLineEdit(field.default)
        edit.setPlaceholderText(field.placeholder)
        if field.secret:
            edit.setEchoMode(QLineEdit.EchoMode.Password)
        edit.setObjectName(field.key)
        self.edits[field.key] = edit
        return edit

    def values(self) -> dict[str, str]:
        return {key: edit.text() for key, edit in self.edits.items()}


class ResultDialog(QDialog):
    def __init__(self, parent: QWidget | None, title: str, body: str, secret: str | None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = dialog_layout(self)
        text = QLabel(body)
        text.setTextFormat(Qt.TextFormat.PlainText)
        text.setFont(mono_font())
        text.setWordWrap(True)
        layout.addWidget(text)
        if secret:
            layout.addWidget(self._secret_row(secret))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _secret_row(self, secret: str) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, SPACE_L, 0, 0)
        layout.addWidget(QLabel("Bundle password (shown once):"))
        field = QLineEdit(secret)
        field.setReadOnly(True)
        field.setFont(mono_font())
        layout.addWidget(field, 1)
        copy = QPushButton("Copy")
        copy.setToolTip("Copies the password; the clipboard is cleared after 45 seconds")
        copy.clicked.connect(lambda: copy_secret(secret))
        layout.addWidget(copy)
        return row


class Dialogs:
    """Every modal interaction of the GUI; tests substitute a scripted implementation."""

    def __init__(self, parent: QWidget | None = None) -> None:
        self.parent = parent

    def ask_passphrase(self, label: str, retry: bool) -> str | None:
        problem = "Wrong passphrase, try again." if retry else ""
        fields = [Field("secret", "Passphrase", secret=True)]
        note = f"Enter {label}."
        dialog = FormDialog(self.parent, "Passphrase", fields, note, problem, "Unlock")
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        return dialog.values()["secret"] if accepted else None

    def ask_fields(self, title: str, fields: list[Field], note: str = "") -> dict[str, str] | None:
        dialog = FormDialog(self.parent, title, fields, note)
        return dialog.values() if dialog.exec() == QDialog.DialogCode.Accepted else None

    def ask_new_passphrase(self, title: str) -> str | None:
        fields = [Field("first", "New passphrase", True), Field("second", "Repeat", True)]
        note = f"At least {MIN_PASSPHRASE_LENGTH} characters. It cannot be recovered."
        values = self.ask_fields(title, fields, note)
        if values is None:
            return None
        if values["first"] != values["second"]:
            self.error("The passphrases don't match.")
            return None
        return values["first"]

    def choose(self, title: str, label: str, options: list[str]) -> str | None:
        item, ok = QInputDialog.getItem(self.parent, title, label, options, 0, False)
        return item if ok else None

    def confirm(self, title: str, text: str) -> bool:
        buttons = QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        answer = QMessageBox.question(
            self.parent, title, text, buttons, QMessageBox.StandardButton.No
        )
        return answer == QMessageBox.StandardButton.Yes

    def info(self, title: str, text: str) -> None:
        _message(self.parent, QMessageBox.Icon.Information, title, text)

    def error(self, text: str) -> None:
        _message(self.parent, QMessageBox.Icon.Critical, "Oyster", text)

    def result(self, title: str, body: str, secret: str | None = None) -> None:
        ResultDialog(self.parent, title, body, secret).exec()

    def help(self, topic: str) -> None:
        HelpDialog(self.parent, topic).exec()

    def ask_factors(self, policy: UnlockPolicy, problem: str) -> FactorAnswer | None:

        dialog = UnlockDialog(self.parent, policy, problem)
        return dialog.answer() if dialog.exec() == QDialog.DialogCode.Accepted else None

    def ask_split(self) -> SplitAnswer | None:

        dialog = SplitDialog(self.parent)
        return dialog.answer() if dialog.exec() == QDialog.DialogCode.Accepted else None

    def ask_totp(self, enrollment: TotpEnrollment) -> str | None:

        dialog = TotpDialog(self.parent, enrollment)
        return dialog.code.text() if dialog.exec() == QDialog.DialogCode.Accepted else None

    def show_recovery_codes(self, codes: list[str]) -> None:

        RecoveryCodesDialog(self.parent, codes).exec()

    def ask_record(self, name: str, record: Record | None, tools: RecordTools) -> RecordForm | None:
        from oyster_pki.gui.record_dialog import RecordDialog

        dialog = RecordDialog(self.parent, name, record, tools)
        return dialog.form() if dialog.exec() == QDialog.DialogCode.Accepted else None

    def show_table(self, title: str, headers: list[str], rows: list[list[str]]) -> None:
        from oyster_pki.gui.record_dialog import TableDialog

        TableDialog(self.parent, title, headers, rows).exec()

    def open_file(self, title: str) -> Path | None:
        name, _ = QFileDialog.getOpenFileName(self.parent, title)
        return Path(name) if name else None

    def save_file(self, title: str, suggested: str) -> Path | None:
        name, _ = QFileDialog.getSaveFileName(self.parent, title, suggested)
        return Path(name) if name else None

    def open_dir(self, title: str) -> Path | None:
        name = QFileDialog.getExistingDirectory(self.parent, title)
        return Path(name) if name else None


def _message(parent: QWidget | None, kind: QMessageBox.Icon, title: str, text: str) -> None:
    # Error texts can carry certificate fields or URLs; show them as plain text, never HTML.
    box = QMessageBox(kind, title, text, QMessageBox.StandardButton.Ok, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.exec()
