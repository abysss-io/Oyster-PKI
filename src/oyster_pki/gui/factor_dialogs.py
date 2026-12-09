from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import (
    KEY_FILE_SUFFIX,
    MAX_CUSTODIANS,
    MIN_CUSTODIANS,
    MIN_PASSPHRASE_LENGTH,
    MIN_THRESHOLD,
)
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.facade.vault_security import FactorAnswer, SplitAnswer
from oyster_pki.features.vault.protection import TotpEnrollment
from oyster_pki.gui.clipboard import copy_secret
from oyster_pki.gui.qr import qr_pixmap
from oyster_pki.gui.theme import SPACE_L, SPACE_M, SPACE_S, mono_font

DEFAULT_CUSTODIANS = 3
SECRET_GROUP = 4
_CUSTODIAN_COLUMNS = ("Custodian", "Passphrase", "Repeat")


def _note(text: str, role: str = "muted") -> QLabel:
    item = QLabel(text)
    item.setWordWrap(True)
    item.setProperty("role", role)
    return item


def _secret(placeholder: str = "") -> QLineEdit:
    edit = QLineEdit()
    edit.setEchoMode(QLineEdit.EchoMode.Password)
    edit.setPlaceholderText(placeholder)
    return edit


def _buttons(dialog: QDialog, ok_text: str) -> QDialogButtonBox:
    box = QDialogButtonBox(
        QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
    )
    ok = box.button(QDialogButtonBox.StandardButton.Ok)
    ok.setText(ok_text)
    ok.setProperty("variant", "primary")
    box.accepted.connect(dialog.accept)
    box.rejected.connect(dialog.reject)
    return box


class UnlockDialog(QDialog):
    def __init__(self, parent: QWidget | None, policy: UnlockPolicy, problem: str) -> None:
        super().__init__(parent)
        self.setWindowTitle("Unlock vault")
        self.setMinimumWidth(460)
        self.policy = policy
        self.passphrase = _secret("vault passphrase")
        self.custodians = {name: _secret("leave empty if absent") for name in policy.custodians}
        self.key_file = QLineEdit()
        self.key_file.setPlaceholderText(f"path to the {KEY_FILE_SUFFIX} file")
        self.code = QLineEdit()
        self.code.setPlaceholderText("6-digit code or a recovery code")
        layout = QVBoxLayout(self)
        layout.setSpacing(SPACE_M)
        layout.addWidget(_note(self._intro()))
        if problem:
            layout.addWidget(_note(problem, "danger"))
        layout.addLayout(self._form())
        layout.addWidget(_buttons(self, "Unlock"))

    def _intro(self) -> str:
        parts = []
        if self.policy.split:
            total = len(self.policy.custodians)
            parts.append(f"any {self.policy.threshold} of {total} custodians")
        else:
            parts.append("the vault passphrase")
        if self.policy.key_file_id:
            parts.append("the key file")
        if self.policy.totp:
            parts.append("a code from your authenticator app")
        listed = ", ".join(parts[:-1]) + f" and {parts[-1]}" if len(parts) > 1 else parts[0]
        return f"Unlocking needs {listed}."

    def _form(self) -> QFormLayout:
        form = QFormLayout()
        form.setVerticalSpacing(SPACE_S + 2)
        if self.policy.split:
            for name, edit in self.custodians.items():
                form.addRow(name, edit)
        else:
            form.addRow("Passphrase", self.passphrase)
        if self.policy.key_file_id:
            form.addRow("Key file", self._key_file_row())
        if self.policy.totp:
            form.addRow("Code", self.code)
        return form

    def _key_file_row(self) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.key_file, 1)
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        layout.addWidget(browse)
        return row

    def _browse(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Vault key file")
        if name:
            self.key_file.setText(name)

    def answer(self) -> FactorAnswer:
        path = self.key_file.text().strip()
        return FactorAnswer(
            passphrase=self.passphrase.text(),
            custodians={name: edit.text() for name, edit in self.custodians.items()},
            key_file=Path(path).expanduser() if path else None,
            code=self.code.text(),
        )


class SplitDialog(QDialog):
    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Split the vault passphrase")
        self.setMinimumWidth(560)
        self.rows: list[tuple[QLineEdit, QLineEdit, QLineEdit]] = []
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(SPACE_S)
        for column, caption in enumerate(_CUSTODIAN_COLUMNS):
            self.grid.addWidget(_note(caption), 0, column)
        self.threshold = QSpinBox()
        self.threshold.setMinimum(MIN_THRESHOLD)
        self.error = _note("", "danger")
        self.error.setVisible(False)
        for _ in range(DEFAULT_CUSTODIANS):
            self._add_row()
        self.threshold.setValue(MIN_THRESHOLD)
        self._build()

    def _build(self) -> None:
        intro = (
            "Each custodian protects a share of the vault key with their own passphrase "
            f"(at least {MIN_PASSPHRASE_LENGTH} characters). The number of custodians chosen "
            "below must unlock together; fewer learn nothing. Let each custodian type their own."
        )
        add = QPushButton("Add custodian")
        add.clicked.connect(self._add_row)
        threshold = QHBoxLayout()
        threshold.addWidget(QLabel("Custodians needed to unlock"))
        threshold.addWidget(self.threshold)
        threshold.addStretch(1)
        threshold.addWidget(add)
        layout = QVBoxLayout(self)
        layout.setSpacing(SPACE_M)
        layout.addWidget(_note(intro))
        layout.addLayout(self.grid)
        layout.addLayout(threshold)
        layout.addWidget(self.error)
        layout.addWidget(_buttons(self, "Split passphrase"))

    def _add_row(self) -> None:
        if len(self.rows) >= MAX_CUSTODIANS:
            return
        name = QLineEdit()
        name.setPlaceholderText(f"name {len(self.rows) + 1}")
        row = (name, _secret(), _secret())
        self.rows.append(row)
        for column, widget in enumerate(row):
            self.grid.addWidget(widget, len(self.rows), column)
        self.threshold.setMaximum(max(MIN_CUSTODIANS, len(self.rows)))

    def accept(self) -> None:
        filled = [row for row in self.rows if row[0].text().strip()]
        mismatched = [row[0].text().strip() for row in filled if row[1].text() != row[2].text()]
        if mismatched:
            self.error.setText(f"Passphrases don't match for: {', '.join(mismatched)}")
            self.error.setVisible(True)
            return
        super().accept()

    def answer(self) -> SplitAnswer:
        pairs = [(n.text().strip(), p.text()) for n, p, _ in self.rows if n.text().strip()]
        return SplitAnswer(pairs, self.threshold.value())


def _grouped(secret: str) -> str:
    return " ".join(secret[i : i + SECRET_GROUP] for i in range(0, len(secret), SECRET_GROUP))


def _copy_row(text: str, display: str, tooltip: str) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, 0)
    field = QLineEdit(display)
    field.setReadOnly(True)
    field.setFont(mono_font())
    layout.addWidget(field, 1)
    copy = QPushButton("Copy")
    copy.setToolTip(tooltip)
    copy.clicked.connect(lambda: copy_secret(text))
    layout.addWidget(copy)
    return row


def _qr_block(uri: str) -> QWidget:
    image = QLabel()
    image.setPixmap(qr_pixmap(uri, dpr=image.devicePixelRatioF()))
    image.setAccessibleName("Authenticator QR code")
    image.setAlignment(Qt.AlignmentFlag.AlignCenter)
    caption = _note("Scan with your authenticator app")
    caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
    block = QWidget()
    column = QVBoxLayout(block)
    column.setContentsMargins(0, 0, 0, 0)
    column.setSpacing(SPACE_S)
    column.addWidget(image)
    column.addWidget(caption)
    return block


class TotpDialog(QDialog):
    def __init__(self, parent: QWidget | None, enrollment: TotpEnrollment) -> None:
        super().__init__(parent)
        self.setWindowTitle("Set up authenticator")
        self.setMinimumWidth(520)
        self.code = QLineEdit()
        self.code.setPlaceholderText("123456")
        self.code.setMaxLength(8)
        copied = "Copies it; the clipboard is cleared after 45 seconds"
        layout = QVBoxLayout(self)
        layout.setSpacing(SPACE_M)
        layout.addWidget(_qr_block(enrollment.uri))
        layout.addWidget(_note("Or in your app choose “Enter a setup key” and type this key:", ""))
        layout.addWidget(_copy_row(enrollment.secret, _grouped(enrollment.secret), copied))
        layout.addWidget(_note("Or paste this link into an app that accepts otpauth links:"))
        layout.addWidget(_copy_row(enrollment.uri, enrollment.uri, copied))
        layout.addWidget(_note("Then type the code the app shows now:", ""))
        layout.addWidget(self.code)
        layout.addWidget(_buttons(self, "Turn on"))


class RecoveryCodesDialog(QDialog):
    def __init__(self, parent: QWidget | None, codes: list[str]) -> None:
        super().__init__(parent)
        self.setWindowTitle("Recovery codes")
        text = "\n".join(codes)
        body = QLabel(text)
        body.setFont(mono_font())
        warning = (
            "Each code unlocks once in place of an authenticator code. They are shown only "
            "now: print them or store them offline, away from this computer."
        )
        copy = QPushButton("Copy all")
        copy.clicked.connect(lambda: copy_secret(text))
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.setSpacing(SPACE_L)
        layout.addWidget(_note(warning, "warning"))
        layout.addWidget(body)
        layout.addWidget(copy)
        layout.addWidget(close)
