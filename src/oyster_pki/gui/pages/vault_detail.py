from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.domain.records import OtpSpec, Record
from oyster_pki.domain.vault import Revision, VaultEntry
from oyster_pki.gui.pages.vault_empty import COMPACT_HINT_WIDTH, EmptyState
from oyster_pki.gui.pages.vault_fields import FieldGrid, icon_button, value_label
from oyster_pki.gui.text import KIND_TEXT, entry_summary, size_text
from oyster_pki.gui.theme import SPACE_S, SPACE_XS
from oyster_pki.gui.widgets import button, chip, label

OTP_TICK_MS = 1000
DETAIL_MIN_WIDTH = 304
DATA_ROLE = Qt.ItemDataRole.UserRole
_FILES_TAB, _HISTORY_TAB = 1, 2
_FILE_KEYS = ("add", "save", "detach")
_HISTORY_KEYS = ("view", "restore")
_NEEDS_ROW = ("save", "detach", "view", "restore")
_TAB_TEXT = {
    "add": "Add…",
    "save": "Save…",
    "detach": "Remove…",
    "view": "View",
    "restore": "Restore…",
}


@dataclass(frozen=True)
class DetailActions:
    copy: Callable[[str, str], None]
    open_url: Callable[[str], None]
    otp: Callable[[OtpSpec, float], tuple[str, int]]
    attachment: Callable[[str, str], None]
    revision: Callable[[str, int], None]


class EntryDetail(QStackedWidget):
    """Read-only view of the selected entry with copy, reveal and file/history actions."""

    def __init__(self, actions: DetailActions, entry_buttons: dict[str, QPushButton]) -> None:
        super().__init__()
        self.setMinimumWidth(DETAIL_MIN_WIDTH)
        self.handlers = actions
        self.entry_buttons = entry_buttons
        self.name = ""
        self.record: Record | None = None
        self.title = label("", "heading")
        self.kind = label("", "caption", selectable=False)
        self.files = _rows("Attachments")
        self.history = _rows("Earlier versions")
        self.buttons: dict[str, QPushButton] = {}
        self.otp_label = QLabel()
        self.timer = QTimer(self)
        self.timer.setInterval(OTP_TICK_MS)
        self.timer.timeout.connect(self._tick)
        self.fields_area = QScrollArea()
        self.tabs = QTabWidget()
        self._build()
        self._connect()
        self.clear()

    def _build(self) -> None:
        empty = EmptyState("note", COMPACT_HINT_WIDTH)
        empty.show_message("Nothing selected", "Select an entry to see its details.")
        self.addWidget(empty)
        self.content = QWidget()
        layout = QVBoxLayout(self.content)
        layout.setContentsMargins(SPACE_XS, 0, 0, 0)
        layout.setSpacing(SPACE_S)
        heading = QVBoxLayout()
        heading.setSpacing(0)
        heading.addWidget(self.title)
        heading.addWidget(self.kind)
        layout.addLayout(heading)
        layout.addLayout(_button_row(list(self.entry_buttons.values())))
        self.fields_area.setWidgetResizable(True)
        self.fields_area.setFrameShape(QFrame.Shape.NoFrame)
        self.fields_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tabs.addTab(self.fields_area, "Details")
        self.tabs.addTab(self._list_tab(self.files, _FILE_KEYS), "Files")
        self.tabs.addTab(self._list_tab(self.history, _HISTORY_KEYS), "History")
        layout.addWidget(self.tabs, 1)
        self.addWidget(self.content)

    def _list_tab(self, items: QListWidget, keys: tuple[str, ...]) -> QWidget:
        tab = QWidget()
        column = QVBoxLayout(tab)
        column.setContentsMargins(0, SPACE_S, 0, 0)
        column.setSpacing(SPACE_S)
        column.addWidget(items, 1)
        for key in keys:
            self.buttons[key] = button(_TAB_TEXT[key], "danger" if key == "detach" else "")
        column.addLayout(_button_row([self.buttons[key] for key in keys]))
        return tab

    def _connect(self) -> None:
        handlers: dict[str, Callable[[], None]] = {
            "add": lambda: self.handlers.attachment("add", ""),
            "save": lambda: self._with_file("save"),
            "detach": lambda: self._with_file("detach"),
            "view": lambda: self._with_revision("view"),
            "restore": lambda: self._with_revision("restore"),
        }
        for key, handler in handlers.items():
            self.buttons[key].clicked.connect(handler)
        self.files.currentRowChanged.connect(lambda _: self._enable_row_buttons())
        self.history.currentRowChanged.connect(lambda _: self._enable_row_buttons())

    def _enable_row_buttons(self) -> None:
        for key in _NEEDS_ROW:
            rows = self.files if key in _FILE_KEYS else self.history
            self.buttons[key].setEnabled(rows.currentRow() >= 0)

    def _with_file(self, what: str) -> None:
        item = self.files.currentItem()
        if item is not None:
            self.handlers.attachment(what, str(item.data(DATA_ROLE)))

    def _with_revision(self, what: str) -> None:
        row = self.history.currentRow()
        if row >= 0:
            self.handlers.revision(what, row)

    def _reset(self, name: str) -> None:
        self.timer.stop()
        self.name = name
        self.record = None
        self.files.clear()
        self.history.clear()
        self._enable_row_buttons()

    def clear(self) -> None:
        self._reset("")
        self.fields_area.setWidget(QWidget())
        self.setCurrentIndex(0)

    def _show(self, entry: VaultEntry, fields: FieldGrid) -> None:
        self.title.setText(self.name)
        self.kind.setText(KIND_TEXT[entry.kind])
        fields.finish()
        self.fields_area.setWidget(fields)
        is_record = entry.kind == VaultEntryKind.RECORD
        for index in (_FILES_TAB, _HISTORY_TAB):
            self.tabs.setTabVisible(index, is_record)
        self.setCurrentWidget(self.content)

    def show_entry(self, name: str, entry: VaultEntry) -> None:
        self._reset(name)
        fields = FieldGrid()
        for caption, value in entry_summary(entry):
            fields.add_text(caption, value)
        self._show(entry, fields)

    def show_record(self, name: str, entry: VaultEntry, record: Record) -> None:
        self._reset(name)
        self.record = record
        fields = FieldGrid()
        self._record_rows(fields, record)
        fields.add_text("Changed", (entry.updated_at or entry.created_at)[:16].replace("T", " "))
        for item in record.attachments:
            row = QListWidgetItem(f"{item.name}  ({size_text(item.size)})", self.files)
            row.setData(DATA_ROLE, item.name)
        for number, old in enumerate(entry.history, start=1):
            self.history.addItem(_revision_text(number, old))
        self.tabs.setTabText(_FILES_TAB, _counted("Files", len(record.attachments)))
        self.tabs.setTabText(_HISTORY_TAB, _counted("History", len(entry.history)))
        self._show(entry, fields)

    def _record_rows(self, fields: FieldGrid, record: Record) -> None:
        if record.expired(date.today()):
            fields.add("Status", chip("Expired", "danger"))
        self._value_row(fields, "Username", record.username, secret=False)
        self._value_row(fields, "Password", record.password, secret=True)
        if record.otp is not None:
            self._otp_row(fields, record.otp)
        if record.url:
            url = record.url
            visit = icon_button("external", "Open URL", lambda: self.handlers.open_url(url))
            fields.add("URL", value_label(url), visit, self._copy_button("URL", url))
        for item in record.fields:
            self._value_row(fields, item.name, item.value, secret=item.protected)
        if record.tags:
            fields.add_text("Tags", ", ".join(record.tags))
        if record.expires:
            fields.add_text("Expires", record.expires.isoformat())
        if record.notes:
            fields.add_text("Notes", record.notes)

    def _copy_button(self, caption: str, value: str) -> QToolButton:
        return icon_button("copy", f"Copy {caption}", lambda: self.handlers.copy(caption, value))

    def _value_row(self, fields: FieldGrid, caption: str, value: str, secret: bool) -> None:
        if not value:
            return
        copy = self._copy_button(caption, value)
        if secret:
            fields.add_secret(caption, value, copy)
        else:
            fields.add(caption, value_label(value, mono=True), copy)

    def _otp_row(self, fields: FieldGrid, spec: OtpSpec) -> None:
        self.otp_label = value_label("", mono=True)
        copy = icon_button("copy", "Copy one-time code", lambda: self._copy_otp(spec))
        fields.add("One-time code", self.otp_label, copy)
        self._tick()
        self.timer.start()

    def _copy_otp(self, spec: OtpSpec) -> None:
        self.handlers.copy("one-time code", self.handlers.otp(spec, time.time())[0])

    def _tick(self) -> None:
        if self.record is None or self.record.otp is None:
            self.timer.stop()
            return
        code, left = self.handlers.otp(self.record.otp, time.time())
        self.otp_label.setText(f"{code}   ({left}s)")


def _rows(name: str) -> QListWidget:
    items = QListWidget()
    items.setProperty("role", "rows")
    items.setAccessibleName(name)
    return items


def _button_row(buttons: list[QPushButton]) -> QHBoxLayout:
    row = QHBoxLayout()
    row.setSpacing(SPACE_S)
    for item in buttons:
        row.addWidget(item)
    row.addStretch(1)
    return row


def _counted(text: str, count: int) -> str:
    return f"{text} ({count})" if count else text


def _revision_text(number: int, old: Revision) -> str:
    return f"#{number}  {old.saved_at[:16].replace('T', ' ')}  ({size_text(old.size)})"
