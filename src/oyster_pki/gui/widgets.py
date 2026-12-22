from __future__ import annotations

import re
from collections.abc import Mapping
from enum import Enum
from typing import Any, Protocol

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.algorithms import Rating, compact
from oyster_pki.domain.constants import CertRole
from oyster_pki.facade.controller import Controller
from oyster_pki.facade.help import topics
from oyster_pki.gui.constants import COMBO_MIN_CHARS, DAYS_MAX, FORM_MAX_WIDTH, Page
from oyster_pki.gui.dialogs import Dialogs
from oyster_pki.gui.icons import pixmap
from oyster_pki.gui.runner import Runner
from oyster_pki.gui.theme import SPACE_L, SPACE_S, SPACE_XL, SPACE_XS, SPACE_XXL

HELP_BUTTON_SIZE = SPACE_XL


class Shell(Protocol):
    """What a page may ask of the main window."""

    controller: Controller
    runner: Runner
    dialogs: Dialogs

    def refresh_all(self) -> None: ...

    def show_page(self, page: Page) -> None: ...

    def notify(self, text: str) -> None: ...

    def workspace_ready(self) -> None: ...

    def start_new_ca(self, parent: str | None) -> None: ...

    def start_issue(self, kind: CertRole) -> None: ...

    def change_theme(self, name: str) -> None: ...


class BasePage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)

    def refresh(self) -> None:
        raise NotImplementedError


def styled(widget: QWidget, role: str) -> QWidget:
    widget.setProperty("role", role)
    return widget


SELECTABLE = (
    Qt.TextInteractionFlag.TextSelectableByMouse
    | Qt.TextInteractionFlag.TextSelectableByKeyboard
    | Qt.TextInteractionFlag.LinksAccessibleByMouse
)


def make_selectable(item: QLabel) -> QLabel:
    item.setTextInteractionFlags(SELECTABLE)
    return item


def label(text: str, role: str = "", selectable: bool = True) -> QLabel:
    item = QLabel(text)
    # Labels show certificate fields, notes and names; never let Qt guess they are HTML.
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setWordWrap(True)
    if selectable:
        make_selectable(item)
    if role:
        item.setProperty("role", role)
    return item


def button(text: str, variant: str = "", tooltip: str = "") -> QPushButton:
    item = QPushButton(text)
    item.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
    if variant:
        item.setProperty("variant", variant)
    item.setToolTip(tooltip)
    return item


def help_button(topic: str, dialogs: Dialogs) -> QToolButton:
    item = QToolButton()
    item.setText("?")
    item.setProperty("role", "help")
    item.setCursor(Qt.CursorShape.PointingHandCursor)
    item.setFixedSize(HELP_BUTTON_SIZE, HELP_BUTTON_SIZE)
    item.setToolTip(topics()[topic].brief)
    item.setAccessibleName(f"Help: {topics()[topic].title}")
    item.clicked.connect(lambda: dialogs.help(topic))
    return item


def add_row(form: QFormLayout, text: str, widget: QWidget, topic: str, dialogs: Dialogs) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(SPACE_S)
    layout.addWidget(widget, 1)
    layout.addWidget(help_button(topic, dialogs))
    form.addRow(text, row)
    return row


def days_box() -> QSpinBox:
    box = QSpinBox()
    box.setRange(0, DAYS_MAX)
    box.setSpecialValueText("(default)")
    return box


def secret_edit(placeholder: str = "") -> QLineEdit:
    edit = QLineEdit()
    edit.setEchoMode(QLineEdit.EchoMode.Password)
    edit.setPlaceholderText(placeholder)
    return edit


def form_layout() -> QFormLayout:
    form = QFormLayout()
    form.setHorizontalSpacing(SPACE_XL)
    form.setVerticalSpacing(SPACE_S + SPACE_XS)
    form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.DontWrapRows)
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    return form


def combo(options: list[tuple[str, str]], empty: str | None = None) -> QComboBox:
    box = QComboBox()
    box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    box.setMinimumContentsLength(COMBO_MIN_CHARS)
    if empty is not None:
        box.addItem(empty, None)
    for text, value in options:
        box.addItem(text, value)
    return box


def rated_combo(ratings: Mapping[Any, Rating], empty: str) -> QComboBox:
    options = [(f"{_value(e)}   {compact(r)}", _value(e)) for e, r in ratings.items()]
    return combo(options, empty)


def _value(item: object) -> str:
    return str(item.value) if isinstance(item, Enum) else str(item)


def selected(box: QComboBox) -> str | None:
    data = box.currentData()
    return None if data is None else str(data)


def select_value(box: QComboBox, value: str | None) -> None:
    index = box.findData(value)
    if index >= 0:
        box.setCurrentIndex(index)


def centered(content: QWidget) -> QWidget:
    """Caps a form's width and centres it, inside a scroll area for small windows."""
    content.setMaximumWidth(FORM_MAX_WIDTH + SPACE_XXL * 2)
    holder = QWidget()
    row = QHBoxLayout(holder)
    row.setContentsMargins(0, 0, 0, 0)
    row.addWidget(content)
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setWidget(holder)
    return scroll


def card(*widgets: QWidget, grow: QWidget | None = None) -> QFrame:
    frame = QFrame()
    frame.setProperty("role", "card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(SPACE_XL, SPACE_L + SPACE_XS, SPACE_XL, SPACE_L + SPACE_XS)
    layout.setSpacing(SPACE_S + SPACE_XS)
    for widget in widgets:
        layout.addWidget(widget, 1 if widget is grow else 0)
    if grow is None:
        layout.addStretch(1)
    return frame


def header(title: str, subtitle: str, topic: str, dialogs: Dialogs) -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, SPACE_S)
    top = QHBoxLayout()
    heading = label(title, "title")
    heading.setWordWrap(False)
    top.addWidget(heading)
    top.addStretch(1)
    top.addWidget(help_button(topic, dialogs))
    layout.addLayout(top)
    layout.addWidget(label(subtitle, "muted"))
    return box


def button_row(*buttons: QWidget) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, SPACE_S, 0, 0)
    layout.setSpacing(SPACE_S)
    for item in buttons:
        layout.addWidget(item)
    layout.addStretch(1)
    return row


def chip(text: str, kind: str = "muted") -> QLabel:
    item = make_selectable(QLabel(text))
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setProperty("chip", kind)
    item.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
    return item


def set_chip(item: QLabel, text: str, kind: str) -> None:
    item.setText(text)
    item.setProperty("chip", kind)
    item.style().unpolish(item)
    item.style().polish(item)


def icon_label(name: str, color: str, size: int) -> QLabel:
    item = QLabel()
    item.setPixmap(pixmap(name, color, size))
    item.setFixedSize(size, size)
    return item


def card_header(title: str, *extras: QWidget) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, SPACE_XS)
    layout.setSpacing(SPACE_S)
    layout.addWidget(label(title, "heading"))
    layout.addStretch(1)
    for extra in extras:
        layout.addWidget(extra)
    return row


def facts(rows: list[tuple[str, QWidget]], columns: int = 1) -> QWidget:
    grid = QGridLayout()
    grid.setContentsMargins(0, 0, 0, 0)
    grid.setHorizontalSpacing(SPACE_L)
    grid.setVerticalSpacing(SPACE_S)
    for column in range(columns):
        grid.setColumnStretch(column * 2 + 1, 1)
    for index, (caption, widget) in enumerate(rows):
        row, column = divmod(index, columns)
        grid.addWidget(label(caption, "muted"), row, column * 2, Qt.AlignmentFlag.AlignTop)
        grid.addWidget(widget, row, column * 2 + 1)
    box = QWidget()
    box.setLayout(grid)
    return box


def page_layout(page: QWidget) -> QVBoxLayout:
    layout = QVBoxLayout(page)
    layout.setContentsMargins(SPACE_XXL, SPACE_XL, SPACE_XXL, SPACE_XL)
    layout.setSpacing(SPACE_L)
    return layout


def split_list(text: str) -> tuple[str, ...]:
    return tuple(item for item in re.split(r"[,\s]+", text) if item)
