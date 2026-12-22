from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QSizePolicy, QToolButton, QWidget

from oyster_pki.gui.icons import icon
from oyster_pki.gui.theme import SPACE_L, SPACE_S, SPACE_XS, active_tokens, mono_font
from oyster_pki.gui.widgets import label

MASK = "••••••••"
ROW_HEIGHT = 32
CAPTION_WIDTH = 104
Click = Callable[[], None]


def icon_button(name: str, tip: str, on_click: Click) -> QToolButton:
    item = QToolButton()
    item.setProperty("role", "icon")
    item.setIcon(icon(name, active_tokens().muted))
    item.setToolTip(tip)
    item.setAccessibleName(tip)
    item.clicked.connect(on_click)
    return item


def value_label(text: str, mono: bool = False) -> QLabel:
    item = label(text)
    # Long tokens must not push the copy buttons out of view.
    item.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    if mono:
        item.setFont(mono_font())
    return item


class FieldGrid(QWidget):
    """Caption, value and icon buttons per row; rebuilt for each entry."""

    def __init__(self) -> None:
        super().__init__()
        self.grid = QGridLayout(self)
        self.grid.setContentsMargins(0, SPACE_S, SPACE_S, SPACE_S)
        self.grid.setHorizontalSpacing(SPACE_L)
        self.grid.setVerticalSpacing(SPACE_XS)
        self.grid.setColumnMinimumWidth(0, CAPTION_WIDTH)
        self.grid.setColumnStretch(1, 1)

    def add(self, caption: str, widget: QWidget, *tools: QToolButton) -> None:
        row = self.grid.rowCount()
        name = label(caption, "muted", selectable=False)
        name.setFixedWidth(CAPTION_WIDTH)
        self.grid.addWidget(name, row, 0, Qt.AlignmentFlag.AlignVCenter)
        box = QWidget()
        box.setMinimumHeight(ROW_HEIGHT)
        line = QHBoxLayout(box)
        line.setContentsMargins(0, 0, 0, 0)
        line.setSpacing(SPACE_XS)
        fills = isinstance(widget, QLabel) and not widget.property("chip")
        line.addWidget(widget, 1 if fills else 0)
        if not fills:
            line.addStretch(1)
        for tool in tools:
            line.addWidget(tool)
        self.grid.addWidget(box, row, 1)

    def add_text(self, caption: str, text: str) -> None:
        self.add(caption, value_label(text))

    def add_secret(self, caption: str, value: str, copy: QToolButton) -> None:
        shown = value_label(MASK, mono=True)
        reveal = icon_button("eye", f"Show or hide {caption}", lambda: _flip(shown, value))
        self.add(caption, shown, reveal, copy)

    def finish(self) -> None:
        self.grid.setRowStretch(self.grid.rowCount(), 1)


def _flip(shown: QLabel, value: str) -> None:
    shown.setText(value if shown.text() == MASK else MASK)
