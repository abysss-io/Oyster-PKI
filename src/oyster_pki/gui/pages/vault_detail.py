from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.records import OtpSpec, Record
from oyster_pki.domain.vault import Revision, VaultEntry
from oyster_pki.gui.icons import icon
from oyster_pki.gui.text import entry_summary, size_text
from oyster_pki.gui.theme import SPACE_S, active_tokens, mono_font
from oyster_pki.gui.widgets import button, chip, form_layout, label

MASK = "••••••••"
OTP_TICK_MS = 1000
NOTES_HEIGHT = 120
DETAIL_MIN_WIDTH = 384


@dataclass(frozen=True)
class DetailActions:
    copy: Callable[[str, str], None]
    open_url: Callable[[str], None]
    otp: Callable[[OtpSpec, float], tuple[str, int]]
    attachment: Callable[[str, str], None]
    revision: Callable[[str, int], None]


def _tool(name: str, tip: str, on_click: Callable[[], None]) -> QToolButton:
    item = QToolButton()
    item.setIcon(icon(name, active_tokens().muted))
    item.setToolTip(tip)
    item.setAccessibleName(tip)
    item.clicked.connect(on_click)
    return item


class EntryDetail(QWidget):
    """Read-only view of the selected entry with copy, reveal and file/history actions."""

    def __init__(self, actions: DetailActions) -> None:
        super().__init__()
        self.setMinimumWidth(DETAIL_MIN_WIDTH)
        self.handlers = actions
        self.name = ""
        self.record: Record | None = None
        self.title = label("Select an entry", "heading")
        self.form = form_layout()
        self.notes = QPlainTextEdit()
        self.notes.setReadOnly(True)
        self.notes.setMaximumHeight(NOTES_HEIGHT)
        self.files = QListWidget()
        self.history = QListWidget()
        self.buttons: dict[str, QPushButton] = {}
        self.otp_label = QLabel()
        self.otp_label.setFont(mono_font())
        self.timer = QTimer(self)
        self.timer.setInterval(OTP_TICK_MS)
        self.timer.timeout.connect(self._tick)
        self.tabs = QTabWidget()
        self._build()
        self._connect()
        self.clear()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.title)
        details = QWidget()
        column = QVBoxLayout(details)
        column.addLayout(self.form)
        column.addWidget(self.notes)
        column.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(details)
        self.tabs.addTab(scroll, "Details")
        self.tabs.addTab(self._list_tab(self.files, ("add", "save", "detach")), "Attachments")
        self.tabs.addTab(self._list_tab(self.history, ("view", "restore")), "History")
        layout.addWidget(self.tabs, 1)

    def _list_tab(self, items: QListWidget, keys: tuple[str, ...]) -> QWidget:
        texts = {"add": "Add…", "save": "Save…", "detach": "Remove", "view": "View"}
        texts["restore"] = "Restore"
        tab = QWidget()
        column = QVBoxLayout(tab)
        column.addWidget(items, 1)
        row = QHBoxLayout()
        row.setSpacing(SPACE_S)
        for key in keys:
            self.buttons[key] = button(texts[key], "danger" if key == "detach" else "")
            row.addWidget(self.buttons[key])
        row.addStretch(1)
        column.addLayout(row)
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

    def _with_file(self, what: str) -> None:
        item = self.files.currentItem()
        if item is not None:
            self.handlers.attachment(what, item.text().split("  (")[0])

    def _with_revision(self, what: str) -> None:
        row = self.history.currentRow()
        if row >= 0:
            self.handlers.revision(what, row)

    def _reset(self, title: str) -> None:
        self.timer.stop()
        self.record = None
        self.title.setText(title)
        while self.form.rowCount():
            self.form.removeRow(0)
        self.notes.clear()
        self.notes.setVisible(False)
        self.files.clear()
        self.history.clear()

    def clear(self) -> None:
        self.name = ""
        self._reset("Select an entry")
        self._enable(False)

    def _enable(self, record: bool) -> None:
        for index in (1, 2):
            self.tabs.setTabEnabled(index, record)
        for key in ("add", "save", "detach", "view", "restore"):
            self.buttons[key].setEnabled(record)

    def show_entry(self, name: str, entry: VaultEntry) -> None:
        self.name = name
        self._reset(name)
        for caption, value in entry_summary(entry):
            self.form.addRow(caption, label(value))
        self._enable(False)

    def show_record(self, name: str, entry: VaultEntry, record: Record) -> None:
        self.name = name
        self._reset(name)
        self.record = record
        self._record_rows(record)
        if record.notes:
            self.notes.setPlainText(record.notes)
            self.notes.setVisible(True)
        for item in record.attachments:
            self.files.addItem(f"{item.name}  ({size_text(item.size)})")
        for number, old in enumerate(entry.history, start=1):
            self.history.addItem(_revision_text(number, old))
        self._enable(True)
        self.tabs.setTabText(1, f"Attachments ({len(record.attachments)})")
        self.tabs.setTabText(2, f"History ({len(entry.history)})")

    def _record_rows(self, record: Record) -> None:
        if record.expired(date.today()):
            self.form.addRow("Status", chip("Expired", "danger"))
        self._value_row("Username", record.username, secret=False)
        self._value_row("Password", record.password, secret=True)
        if record.url:
            self._url_row(record.url)
        if record.otp is not None:
            self._otp_row(record.otp)
        if record.tags:
            self.form.addRow("Tags", label(", ".join(record.tags)))
        if record.expires:
            self.form.addRow("Expires", label(record.expires.isoformat()))
        for item in record.fields:
            self._value_row(item.name, item.value, secret=item.protected)

    def _value_row(self, caption: str, value: str, secret: bool) -> None:
        if not value:
            return
        shown = label(MASK if secret else value)
        shown.setFont(mono_font())
        shown.setWordWrap(True)
        row = QHBoxLayout()
        row.setSpacing(SPACE_S)
        row.addWidget(shown, 1)
        if secret:
            row.addWidget(_tool("eye", f"Show {caption}", lambda: _flip(shown, value)))
        row.addWidget(_tool("copy", f"Copy {caption}", lambda: self.handlers.copy(caption, value)))
        self.form.addRow(caption, _holder(row))

    def _url_row(self, url: str) -> None:
        row = QHBoxLayout()
        row.addWidget(label(url), 1)
        row.addWidget(_tool("external", "Open URL", lambda: self.handlers.open_url(url)))
        row.addWidget(_tool("copy", "Copy URL", lambda: self.handlers.copy("URL", url)))
        self.form.addRow("URL", _holder(row))

    def _otp_row(self, spec: OtpSpec) -> None:
        self.otp_label = QLabel()
        self.otp_label.setFont(mono_font())
        row = QHBoxLayout()
        row.addWidget(self.otp_label, 1)
        copy = _tool("copy", "Copy one-time code", lambda: self._copy_otp(spec))
        row.addWidget(copy)
        self.form.addRow("One-time code", _holder(row))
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


def _holder(row: QHBoxLayout) -> QWidget:
    row.setContentsMargins(0, 0, 0, 0)
    box = QWidget()
    box.setLayout(row)
    return box


def _flip(shown: QLabel, value: str) -> None:
    shown.setText(value if shown.text() == MASK else MASK)


def _revision_text(number: int, old: Revision) -> str:
    return f"#{number}  saved {old.saved_at[:19].replace('T', ' ')}  ({size_text(old.size)})"
