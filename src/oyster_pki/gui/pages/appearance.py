from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import QButtonGroup, QFrame, QHBoxLayout, QRadioButton, QWidget

from oyster_pki.gui.theme import (
    SPACE_M,
    SPACE_S,
    SPACE_XS,
    THEMES,
    Tokens,
    active_tokens,
    available_themes,
)
from oyster_pki.gui.widgets import Shell, card, card_header, label

SWATCH_CELL = 16
SWATCH_RADIUS = 4
SWATCH_PADDING = SPACE_XS


class Swatch(QWidget):
    def __init__(self, tokens: Tokens) -> None:
        super().__init__()
        self.tokens = tokens
        self.setFixedSize(self.sizeHint())
        self.setAccessibleName(f"{tokens.name} colours")

    def sizeHint(self) -> QSize:
        cells = len(self._colors())
        return QSize(cells * SWATCH_CELL + 2 * SWATCH_PADDING, SWATCH_CELL + 2 * SWATCH_PADDING)

    def _colors(self) -> list[str]:
        t = self.tokens
        return [t.surface, t.accent, t.text, t.muted]

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(self.tokens.border)))
        painter.setBrush(QColor(self.tokens.bg))
        area = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        painter.drawRoundedRect(area, SWATCH_RADIUS, SWATCH_RADIUS)
        painter.setPen(Qt.PenStyle.NoPen)
        for index, color in enumerate(self._colors()):
            painter.setBrush(QColor(color))
            x = SWATCH_PADDING + index * SWATCH_CELL
            cell = QRectF(x, SWATCH_PADDING, SWATCH_CELL, SWATCH_CELL)
            painter.drawRoundedRect(cell, SWATCH_RADIUS, SWATCH_RADIUS)


class AppearanceSection(QFrame):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.options: dict[str, QRadioButton] = {}
        current = active_tokens().name
        rows = [self._row(name, name == current) for name in available_themes()]
        self.group.buttonToggled.connect(self._toggled)
        inner = card(
            card_header("Appearance"),
            label("Choose the colour theme. Light is the default.", "muted"),
            *rows,
        )
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(inner)

    def _row(self, name: str, checked: bool) -> QWidget:
        radio = QRadioButton(name)
        radio.setChecked(checked)
        self.group.addButton(radio)
        self.options[name] = radio
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, SPACE_XS, 0, SPACE_XS)
        layout.setSpacing(SPACE_M + SPACE_S)
        layout.addWidget(radio)
        layout.addStretch(1)
        layout.addWidget(Swatch(THEMES[name]))
        return row

    def _toggled(self, button: QRadioButton, checked: bool) -> None:
        if checked:
            self.shell.change_theme(button.text())
