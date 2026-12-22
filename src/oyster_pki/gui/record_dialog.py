from __future__ import annotations

from datetime import date

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPlainTextEdit,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.errors import OysterError
from oyster_pki.domain.records import Record, otp_text
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.gui.dialog_parts import dialog_buttons, dialog_layout
from oyster_pki.gui.password_panel import PasswordPanel
from oyster_pki.gui.record_types import Check, Generate, Rate
from oyster_pki.gui.theme import SPACE_M, SPACE_S, SPACE_XXL
from oyster_pki.gui.widgets import button, form_layout, label

FIELD_COLUMNS = ["Name", "Value", "Protected"]
NOTES_MIN_HEIGHT = 96
FIELDS_MIN_HEIGHT = 112
DIALOG_MIN_WIDTH = 640
DIALOG_HEIGHT = 800
TABLE_DIALOG_SIZE = (760, 480)
TAG_SEPARATOR = ","
_PROTECTED_COLUMN = 2


def _line(value: str, name: str, placeholder: str = "") -> QLineEdit:
    edit = QLineEdit(value)
    edit.setObjectName(name)
    edit.setPlaceholderText(placeholder)
    return edit


class RecordDialog(QDialog):
    """Create or edit a record; validation runs before the dialog closes."""

    def __init__(
        self,
        parent: QWidget | None,
        name: str,
        record: Record | None,
        tools: tuple[Generate, Rate, Check],
    ) -> None:
        super().__init__(parent)
        generate, rate, self._check = tools
        self.original = name or None
        current = record or Record()
        self.setWindowTitle("Edit record" if record else "New record")
        self.setMinimumWidth(DIALOG_MIN_WIDTH)
        self.name = _line(name, "name", "Group/Title, e.g. Servers/db primary")
        self.username = _line(current.username, "username")
        self.password = PasswordPanel(generate, rate, current.password)
        self.url = _line(current.url, "url", "https://")
        self.tags = _line(", ".join(current.tags), "tags", "prod, database")
        self.otp = _line(otp_text(current.otp), "otp", "base32 or otpauth://")
        self.otp.setEchoMode(QLineEdit.EchoMode.Password)
        self.expires_on = QCheckBox("Expires")
        self.expires = QDateEdit()
        self.expires.setCalendarPopup(True)
        self._set_expiry(current.expires)
        self.notes = QPlainTextEdit(current.notes)
        self.notes.setMinimumHeight(NOTES_MIN_HEIGHT)
        self.fields = self._fields_table(current)
        self.problem = label("", "muted")
        self.problem.setProperty("chip", "danger")
        self.problem.setVisible(False)
        self._build()

    def _set_expiry(self, when: date | None) -> None:
        self.expires_on.setChecked(when is not None)
        chosen = when or date.today()
        self.expires.setDate(QDate(chosen.year, chosen.month, chosen.day))
        self.expires.setEnabled(when is not None)
        self.expires_on.toggled.connect(self.expires.setEnabled)

    def _fields_table(self, record: Record) -> QTableWidget:
        table = QTableWidget(0, len(FIELD_COLUMNS))
        table.setObjectName("fields")
        table.setHorizontalHeaderLabels(FIELD_COLUMNS)
        table.setMinimumHeight(FIELDS_MIN_HEIGHT)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setSectionResizeMode(
            _PROTECTED_COLUMN, QHeaderView.ResizeMode.ResizeToContents
        )
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        for item in record.fields:
            self._add_field(table, item.name, item.value, item.protected)
        return table

    @staticmethod
    def _add_field(table: QTableWidget, name: str, value: str, protected: bool) -> None:
        row = table.rowCount()
        table.insertRow(row)
        table.setItem(row, 0, QTableWidgetItem(name))
        table.setItem(row, 1, QTableWidgetItem(value))
        box = QCheckBox()
        box.setChecked(protected)
        box.setAccessibleName("Protected field")
        table.setCellWidget(row, _PROTECTED_COLUMN, box)

    def _build(self) -> None:
        layout = dialog_layout(self)
        body = QWidget()
        form = form_layout()
        body.setLayout(form)
        form.setContentsMargins(0, 0, SPACE_M, 0)
        form.addRow("Title", self.name)
        form.addRow("Username", self.username)
        form.addRow("Password", self.password)
        form.addRow("URL", self.url)
        form.addRow("Tags", self.tags)
        form.addRow("One-time code", self.otp)
        form.addRow(self.expires_on, self.expires)
        form.addRow("Notes", self.notes)
        form.addRow("Custom fields", self._fields_box())
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        layout.addWidget(scroll, 1)
        layout.addWidget(self.problem)
        layout.addWidget(dialog_buttons(self, "Save"))
        self.resize(DIALOG_MIN_WIDTH, min(DIALOG_HEIGHT, self._screen_height()))

    def _screen_height(self) -> int:
        return self.screen().availableGeometry().height() - SPACE_XXL * 2

    def _fields_box(self) -> QWidget:
        box = QWidget()
        column = QVBoxLayout(box)
        column.setContentsMargins(0, 0, 0, 0)
        column.addWidget(self.fields)
        row = QHBoxLayout()
        row.setSpacing(SPACE_S)
        add = button("Add field", "", "Add a custom field")
        add.clicked.connect(lambda: self._add_field(self.fields, "", "", False))
        remove = button("Remove field", "", "Remove the selected custom field")
        remove.clicked.connect(self._remove_field)
        row.addWidget(add)
        row.addWidget(remove)
        row.addStretch(1)
        column.addLayout(row)
        return box

    def _remove_field(self) -> None:
        rows = sorted({i.row() for i in self.fields.selectedIndexes()}, reverse=True)
        for row in rows:
            self.fields.removeRow(row)

    def _field_values(self) -> list[dict[str, object]]:
        values: list[dict[str, object]] = []
        for row in range(self.fields.rowCount()):
            name, value = self.fields.item(row, 0), self.fields.item(row, 1)
            box = self.fields.cellWidget(row, _PROTECTED_COLUMN)
            protected = isinstance(box, QCheckBox) and box.isChecked()
            if name is not None and name.text().strip():
                text = value.text() if value else ""
                values.append({"name": name.text().strip(), "value": text, "protected": protected})
        return values

    def form(self) -> RecordForm:
        picked = self.expires.date()
        values: dict[str, object] = {
            "username": self.username.text(),
            "password": self.password.text(),
            "url": self.url.text().strip(),
            "tags": [t for t in self.tags.text().split(TAG_SEPARATOR) if t.strip()],
            "otp": self.otp.text(),
            "expires": (
                date(picked.year(), picked.month(), picked.day())
                if self.expires_on.isChecked()
                else None
            ),
            "notes": self.notes.toPlainText(),
            "fields": self._field_values(),
        }
        return RecordForm(self.name.text().strip(), values, self.original)

    def accept(self) -> None:
        try:
            self._check(self.form())
        except OysterError as exc:
            self.problem.setText(str(exc))
            self.problem.setVisible(True)
            return
        super().accept()


class TableDialog(QDialog):
    """Read-only table, e.g. the vault journal."""

    def __init__(
        self, parent: QWidget | None, title: str, headers: list[str], rows: list[list[str]]
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(*TABLE_DIALOG_SIZE)
        table = QTableWidget(len(rows), len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setStretchLastSection(True)
        for row, values in enumerate(rows):
            for column, text in enumerate(values):
                table.setItem(row, column, QTableWidgetItem(text))
        table.setShowGrid(False)
        table.setAlternatingRowColors(True)
        table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft)
        table.resizeColumnsToContents()
        layout = dialog_layout(self)
        layout.addWidget(table)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
