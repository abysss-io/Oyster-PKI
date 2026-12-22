from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from oyster_pki.domain.constants import KEY_FILE_SUFFIX
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.gui.dialogs import Field
from oyster_pki.gui.theme import SPACE_L, SPACE_M, SPACE_S, SPACE_XS, active_tokens
from oyster_pki.gui.widgets import Shell, button, chip, icon_label, label, set_chip

FACTOR_ICON_SIZE = 22
KEY_FILE_NAME = f"oyster-vault{KEY_FILE_SUFFIX}"
_ROWS = (
    ("unlock", "users", "Unlock", "Who must be present to open the vault."),
    ("key_file", "file-key", "Key file", "Something you have: a file on removable media."),
    ("totp", "phone", "Authenticator", "A 6-digit code from an app on your phone."),
)


class SecurityPanel(QWidget):
    """Vault protection settings: split passphrase, key file and authenticator."""

    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.policy: UnlockPolicy | None = None
        self.states: dict[str, QLabel] = {}
        self.details: dict[str, QLabel] = {}
        self.buttons: dict[str, QPushButton] = {
            "passwd": button("Change passphrase…"),
            "split": button("Split passphrase…"),
            "key_file": button("Add key file…"),
            "totp": button("Set up…"),
        }
        for key, widget in self.buttons.items():
            widget.clicked.connect(getattr(self, key))
        self._build()

    def _build(self) -> None:
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(SPACE_L)
        grid.setVerticalSpacing(SPACE_M)
        grid.setColumnStretch(1, 1)
        actions = {"unlock": ("passwd", "split"), "key_file": ("key_file",), "totp": ("totp",)}
        middle = Qt.AlignmentFlag.AlignVCenter
        for row, (key, icon_name, title, hint) in enumerate(_ROWS):
            self.states[key] = chip("Off")
            self.details[key] = label(hint, "caption")
            mark = icon_label(icon_name, active_tokens().accent, FACTOR_ICON_SIZE)
            grid.addWidget(mark, row, 0, middle)
            grid.addLayout(self._factor_text(key, title), row, 1)
            buttons = QHBoxLayout()
            buttons.setSpacing(SPACE_S)
            buttons.addStretch(1)
            for name in actions[key]:
                buttons.addWidget(self.buttons[name])
            grid.addLayout(buttons, row, 2, middle)

    def _factor_text(self, key: str, title: str) -> QVBoxLayout:
        head = QHBoxLayout()
        head.setSpacing(SPACE_S)
        name = label(title, "heading")
        name.setWordWrap(False)
        head.addWidget(name)
        head.addWidget(self.states[key])
        head.addStretch(1)
        text = QVBoxLayout()
        text.setSpacing(SPACE_XS)
        text.addLayout(head)
        text.addWidget(self.details[key])
        return text

    def show_policy(self, policy: UnlockPolicy | None) -> None:
        self.policy = policy
        for widget in self.buttons.values():
            widget.setEnabled(policy is not None)
        if policy is None:
            return
        if policy.split:
            total = len(policy.custodians)
            set_chip(self.states["unlock"], f"{policy.threshold} of {total}", "success")
            self.details["unlock"].setText("Custodians: " + ", ".join(policy.custodians))
        else:
            set_chip(self.states["unlock"], "1 passphrase", "muted")
            self.details["unlock"].setText(_ROWS[0][3])
        key_file = policy.key_file_id is not None
        set_chip(self.states["key_file"], "Required" if key_file else "Off", _kind(key_file))
        self.buttons["key_file"].setText("Remove key file" if key_file else "Add key file…")
        set_chip(self.states["totp"], "Required" if policy.totp else "Off", _kind(policy.totp))
        self.buttons["totp"].setText("Turn off…" if policy.totp else "Set up…")

    def _done(self, message: str) -> None:
        self.shell.notify(message)
        self.shell.refresh_all()

    def passwd(self) -> None:
        secret = self.shell.dialogs.ask_new_passphrase("Change vault passphrase")
        if secret is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.vault_change_passphrase(secret),
            lambda _: self._done("Vault passphrase changed"),
        )

    def split(self) -> None:
        answer = self.shell.dialogs.ask_split()
        if answer is None:
            return
        total = len(answer.custodians)
        self.shell.runner.run(
            lambda: self.shell.controller.vault_split(answer.custodians, answer.threshold),
            lambda _: self._done(f"Vault now needs {answer.threshold} of {total} custodians"),
        )

    def key_file(self) -> None:
        if self.policy is not None and self.policy.key_file_id:
            self._remove_key_file()
            return
        target = self.shell.dialogs.save_file("Save the new vault key file", KEY_FILE_NAME)
        if target is None:
            return

        def saved(path: object) -> None:
            note = "Keep it on removable media and back it up: a lost key file cannot be rebuilt."
            self.shell.dialogs.info("Key file created", f"Saved to {path}.\n\n{note}")
            self._done("The vault now requires its key file")

        self.shell.runner.run(lambda: self.shell.controller.vault_add_key_file(target), saved)

    def _remove_key_file(self) -> None:
        question = "Stop requiring the key file? The vault passphrase alone will unlock it."
        if not self.shell.dialogs.confirm("Remove key file", question):
            return
        self.shell.runner.run(
            self.shell.controller.vault_remove_key_file,
            lambda _: self._done("The vault no longer needs a key file"),
        )

    def totp(self) -> None:
        if self.policy is not None and self.policy.totp:
            self._totp_off()
            return
        enrollment = self.shell.controller.totp_begin()
        code = self.shell.dialogs.ask_totp(enrollment)
        if code is None:
            return

        def enabled(codes: object) -> None:
            if isinstance(codes, list):
                self.shell.dialogs.show_recovery_codes([str(item) for item in codes])
            self._done("Authenticator codes are now required")

        self.shell.runner.run(
            lambda: self.shell.controller.totp_enable(enrollment.secret, code), enabled
        )

    def _totp_off(self) -> None:
        fields = [Field("code", "Authenticator or recovery code")]
        values = self.shell.dialogs.ask_fields("Turn off authenticator", fields)
        if values is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.totp_disable(values["code"]),
            lambda _: self._done("Authenticator codes are no longer required"),
        )


def _kind(on: bool) -> str:
    return "success" if on else "muted"
