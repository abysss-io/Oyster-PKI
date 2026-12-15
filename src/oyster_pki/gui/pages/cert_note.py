from __future__ import annotations

import html

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit, QVBoxLayout, QWidget

from oyster_pki.domain.tls_constants import NOTE_MAX_CHARS
from oyster_pki.gui.theme import SPACE_S, SPACE_XS
from oyster_pki.gui.widgets import button, label

NOTE_EDIT_HEIGHT = 96


def note_tooltip(note: str) -> str:
    # Qt renders tooltips that look like HTML as rich text; escaping keeps a note plain text.
    return f"<p>{html.escape(note).replace(chr(10), '<br>')}</p>" if note else ""


class NoteEditor(QWidget):
    """A free-text comment for the selected certificate; saving is left to the page."""

    save_requested = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self._saved = ""
        self.edit = QPlainTextEdit()
        self.edit.setAccessibleName("Certificate note")
        self.edit.setPlaceholderText("Add a note: owner, where it is deployed, ticket, reminder…")
        self.edit.setFixedHeight(NOTE_EDIT_HEIGHT)
        self.edit.textChanged.connect(self._changed)
        self.count = label("", "caption", selectable=False)
        self.save = button("Save note", "primary", "Store the note in this workspace")
        self.revert = button("Revert", "", "Discard unsaved changes")
        self.save.clicked.connect(lambda: self.save_requested.emit(self.text()))
        self.revert.clicked.connect(lambda: self.edit.setPlainText(self._saved))
        self._layout()
        self.load(None, "")

    def _layout(self) -> None:
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE_XS)
        column.addWidget(label("Note", "heading", selectable=False))
        column.addWidget(self.edit)
        row = QHBoxLayout()
        row.setSpacing(SPACE_S)
        row.addWidget(self.count, 1)
        row.addWidget(self.revert)
        row.addWidget(self.save)
        column.addLayout(row)

    def text(self) -> str:
        return self.edit.toPlainText()

    def load(self, slug: str | None, note: str) -> None:
        self._saved = note
        self.edit.setEnabled(slug is not None)
        self.edit.setPlainText(note)
        self._changed()

    def _changed(self) -> None:
        length = len(self.text().strip())
        dirty = self.edit.isEnabled() and self.text().strip() != self._saved
        too_long = length > NOTE_MAX_CHARS
        self.count.setText(f"{length} / {NOTE_MAX_CHARS}" + ("  · too long" if too_long else ""))
        self.count.setProperty("role", "danger" if too_long else "caption")
        self.count.style().unpolish(self.count)
        self.count.style().polish(self.count)
        self.save.setEnabled(dirty and not too_long)
        self.revert.setEnabled(dirty)
