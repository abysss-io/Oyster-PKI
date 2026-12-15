from __future__ import annotations

from collections.abc import Callable

from PySide6.QtWidgets import (
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.inspect import CertInfo
from oyster_pki.facade.analyse_text import cert_rows, extension_rows
from oyster_pki.gui.theme import SPACE_S, mono_font
from oyster_pki.gui.widgets import button, button_row, form_layout, label

PANE_MIN_WIDTH = 400
_MONO_ROWS = {"Serial", "SHA-256", "SHA-1", "SKI", "AKI"}


def _table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setWordWrap(True)
    table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
    table.horizontalHeader().setStretchLastSection(True)
    return table


class CertPane(QTabWidget):
    """General fields, every extension, and the PEM of one certificate."""

    def __init__(self, copy: Callable[[str, str], None], save: Callable[[CertInfo], None]) -> None:
        super().__init__()
        self.setMinimumWidth(PANE_MIN_WIDTH)
        self.info: CertInfo | None = None
        self.title = label("Select a certificate", "heading")
        self.form = form_layout()
        self.values: dict[str, QLabel] = {}
        self.extensions = _table(["Extension", "Value"])
        self.pem = QPlainTextEdit()
        self.pem.setReadOnly(True)
        self.pem.setFont(mono_font())
        self.copy_button = button("Copy PEM")
        self.save_button = button("Save PEM…")
        self.copy_button.clicked.connect(lambda: self.info and copy("certificate", self.info.pem))
        self.save_button.clicked.connect(lambda: self.info and save(self.info))
        self.addTab(self._general(), "General")
        self.addTab(self.extensions, "Extensions")
        self.addTab(self._pem_tab(), "PEM")
        self.show_cert(None)

    def _general(self) -> QWidget:
        body = QWidget()
        column = QVBoxLayout(body)
        column.setContentsMargins(SPACE_S, SPACE_S, SPACE_S, SPACE_S)
        column.addWidget(self.title)
        column.addLayout(self.form)
        column.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(body)
        return scroll

    def _pem_tab(self) -> QWidget:
        body = QWidget()
        column = QVBoxLayout(body)
        column.addWidget(button_row(self.copy_button, self.save_button))
        column.addWidget(self.pem, 1)
        return body

    def show_cert(self, info: CertInfo | None) -> None:
        self.info = info
        while self.form.rowCount():
            self.form.removeRow(0)
        self.extensions.setRowCount(0)
        self.values = {}
        self.title.setText(info.common_name if info else "Select a certificate")
        self.pem.setPlainText(info.pem if info else "")
        for widget in (self.copy_button, self.save_button):
            widget.setEnabled(info is not None)
        if info is None:
            return
        self._fill(info)

    def _fill(self, info: CertInfo) -> None:
        for caption, value in cert_rows(info):
            item = label(value)
            item.setWordWrap(True)
            if caption in _MONO_ROWS:
                item.setFont(mono_font())
            self.form.addRow(caption, item)
            self.values[caption] = item
        for row, (name, value) in enumerate(extension_rows(info)):
            self.extensions.insertRow(row)
            self.extensions.setItem(row, 0, QTableWidgetItem(name))
            self.extensions.setItem(row, 1, QTableWidgetItem(value))
        self.extensions.resizeRowsToContents()

    def field(self, caption: str) -> str:
        item = self.values.get(caption)
        return item.text() if item else ""
