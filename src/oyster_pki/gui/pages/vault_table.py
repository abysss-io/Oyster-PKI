from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.domain.vault import VaultEntry
from oyster_pki.gui.copy_support import enable_copy
from oyster_pki.gui.icons import icon
from oyster_pki.gui.text import KIND_TEXT, entry_row
from oyster_pki.gui.theme import active_tokens

COLUMNS = ["Name", "Kind", "Username", "URL", "Changed"]
NAME_MIN_WIDTH = 208
TABLE_MIN_WIDTH = 224
# Optional columns in the order they appear as the table gets wider.
_OPTIONAL = ((2, 128), (3, 176), (4, 104), (1, 104))
KIND_ICONS = {
    VaultEntryKind.RECORD: "lock",
    VaultEntryKind.FILE: "file-key",
    VaultEntryKind.SECRET: "key",
    VaultEntryKind.CA_KEY: "shield",
    VaultEntryKind.ATTACHMENT: "file-key",
}


class EntryTable(QTableWidget):
    """Entries of a vault; keeps names readable by dropping columns when space is short."""

    def __init__(self) -> None:
        super().__init__(0, len(COLUMNS))
        self.setHorizontalHeaderLabels(COLUMNS)
        self.setAccessibleName("Entries")
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setTabKeyNavigation(False)
        self.setMinimumWidth(TABLE_MIN_WIDTH)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.verticalHeader().setVisible(False)
        self._set_columns()
        enable_copy(self)

    def _set_columns(self) -> None:
        header = self.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setHighlightSections(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column, width in _OPTIONAL:
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Fixed)
            self.setColumnWidth(column, width)

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        spare = self.viewport().width() - NAME_MIN_WIDTH
        for column, width in _OPTIONAL:
            spare -= width
            self.setColumnHidden(column, spare < 0)

    def show_entries(self, names: list[str], entries: dict[str, VaultEntry]) -> None:
        self.setRowCount(len(names))
        for row, name in enumerate(names):
            entry = entries[name]
            for column, text in enumerate(entry_row(name, entry)):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if column == 0:
                    item.setIcon(icon(KIND_ICONS[entry.kind], active_tokens().muted))
                    item.setToolTip(f"{name}\n{KIND_TEXT[entry.kind]}")
                self.setItem(row, column, item)
