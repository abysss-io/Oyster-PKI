from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLineEdit,
    QSpinBox,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import (
    DEFAULT_PASSWORD_LENGTH,
    GENERATOR_MAX_LENGTH,
    GENERATOR_MIN_LENGTH,
    PasswordStrength,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.passwords import GeneratorOptions
from oyster_pki.gui.icons import icon
from oyster_pki.gui.record_types import Generate, Rate
from oyster_pki.gui.theme import SPACE_S, active_tokens, mono_font
from oyster_pki.gui.widgets import button, chip, set_chip

_CHIP = {
    PasswordStrength.POOR: "danger",
    PasswordStrength.WEAK: "warning",
    PasswordStrength.GOOD: "success",
    PasswordStrength.EXCELLENT: "success",
}
_CLASSES = (("lower", "a-z"), ("upper", "A-Z"), ("digits", "0-9"), ("symbols", "!#%"))


class PasswordPanel(QWidget):
    """Password field with show/hide, a generator and a live strength chip."""

    def __init__(self, generate: Generate, rate: Rate, value: str = "") -> None:
        super().__init__()
        self._generate = generate
        self._rate = rate
        self.edit = QLineEdit(value)
        self.edit.setObjectName("password")
        self.edit.setFont(mono_font())
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.textChanged.connect(self._rate_now)
        self.strength = chip("", "muted")
        self.reveal = self._reveal_button()
        self.length = QSpinBox()
        self.length.setRange(GENERATOR_MIN_LENGTH, GENERATOR_MAX_LENGTH)
        self.length.setValue(DEFAULT_PASSWORD_LENGTH)
        self.length.setAccessibleName("Generated password length")
        self.classes = {key: QCheckBox(text) for key, text in _CLASSES}
        for box in self.classes.values():
            box.setChecked(True)
        self.generate_button = button("Generate", "", "Fill in a random password")
        self.generate_button.clicked.connect(self.generate)
        self._build()
        self._rate_now(value)

    def _reveal_button(self) -> QToolButton:
        item = QToolButton()
        item.setCheckable(True)
        item.setIcon(icon("unlock", active_tokens().muted))
        item.setToolTip("Show or hide the password")
        item.setAccessibleName("Show password")
        item.toggled.connect(self._toggle)
        return item

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_S)
        top = QHBoxLayout()
        top.setSpacing(SPACE_S)
        top.addWidget(self.edit, 1)
        top.addWidget(self.reveal)
        top.addWidget(self.strength)
        layout.addLayout(top)
        tools = QHBoxLayout()
        tools.setSpacing(SPACE_S)
        tools.addWidget(self.generate_button)
        tools.addWidget(self.length)
        for box in self.classes.values():
            tools.addWidget(box)
        tools.addStretch(1)
        layout.addLayout(tools)

    def _toggle(self, shown: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password
        self.edit.setEchoMode(mode)

    def _rate_now(self, text: str) -> None:
        if not text:
            set_chip(self.strength, "empty", "muted")
            return
        rating = self._rate(text)
        set_chip(
            self.strength, f"{rating.level.value} · {rating.bits:.0f} bits", _CHIP[rating.level]
        )

    def options(self) -> GeneratorOptions:
        chosen = {key: box.isChecked() for key, box in self.classes.items()}
        return GeneratorOptions(length=self.length.value(), **chosen)

    def generate(self) -> None:
        try:
            self.edit.setText(self._generate(self.options()))
        except InputError as exc:
            self.edit.setToolTip(str(exc))
            set_chip(self.strength, str(exc), "danger")

    def text(self) -> str:
        return self.edit.text()
