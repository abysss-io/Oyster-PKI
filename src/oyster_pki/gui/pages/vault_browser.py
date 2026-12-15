from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.vault import VaultEntry
from oyster_pki.gui.copy_support import enable_copy
from oyster_pki.gui.icons import icon
from oyster_pki.gui.text import entry_row
from oyster_pki.gui.theme import SPACE_S, active_tokens

COLUMNS = ["Name", "Kind", "Username", "URL", "Changed"]
ALL_GROUPS = "All entries"
GROUP_SEPARATOR = "/"
TREE_MIN_WIDTH = 160
TREE_MAX_WIDTH = 240
TABLE_MIN_HEIGHT = 160
GROUP_ROLE = Qt.ItemDataRole.UserRole
Matcher = Callable[[dict[str, VaultEntry], str], list[str]]


def groups_of(names: list[str]) -> list[str]:
    found: set[str] = set()
    for name in names:
        parts = name.split(GROUP_SEPARATOR)[:-1]
        found |= {GROUP_SEPARATOR.join(parts[: i + 1]) for i in range(len(parts))}
    return sorted(found)


def in_group(name: str, group: str) -> bool:
    return not group or name.startswith(group + GROUP_SEPARATOR)


class EntryBrowser(QWidget):
    """Group tree, search box and entry table; the page owns the data."""

    selection_changed = Signal()
    activated = Signal()

    def __init__(self, matcher: Matcher) -> None:
        super().__init__()
        self._matcher = matcher
        self._entries: dict[str, VaultEntry] = {}
        self._quiet = False
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search names, users, URLs and tags")
        self.search.setClearButtonEnabled(True)
        self.search.addAction(
            icon("search", active_tokens().muted), QLineEdit.ActionPosition.LeadingPosition
        )
        self.search.textChanged.connect(self._fill_table)
        self.tree = self._tree()
        self.table = self._table()
        self._build()

    def _tree(self) -> QTreeWidget:
        tree = QTreeWidget()
        tree.setHeaderHidden(True)
        tree.setMinimumWidth(TREE_MIN_WIDTH)
        tree.setMaximumWidth(TREE_MAX_WIDTH)
        tree.setAccessibleName("Groups")
        tree.currentItemChanged.connect(lambda *_: self._fill_table())
        return tree

    def _table(self) -> QTableWidget:
        table = QTableWidget(0, len(COLUMNS))
        table.setHorizontalHeaderLabels(COLUMNS)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setAlternatingRowColors(True)
        table.setMinimumHeight(TABLE_MIN_HEIGHT)
        table.verticalHeader().setVisible(False)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)
        table.itemSelectionChanged.connect(self._changed)
        table.itemDoubleClicked.connect(lambda _: self.activated.emit())
        enable_copy(table)
        return table

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_S)
        layout.addWidget(self.search)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.tree)
        splitter.addWidget(self.table)
        splitter.setStretchFactor(1, 1)
        row = QHBoxLayout()
        row.addWidget(splitter)
        layout.addLayout(row, 1)

    def _changed(self) -> None:
        if not self._quiet:
            self.selection_changed.emit()

    def set_entries(self, entries: dict[str, VaultEntry], select: str | None = None) -> None:
        keep = select or self.selected()
        self._quiet = True
        self._entries = dict(entries)
        self._fill_tree()
        self._fill_table()
        if keep:
            self.select(keep)
        self._quiet = False
        self.selection_changed.emit()

    def clear(self) -> None:
        self.set_entries({})

    def _fill_tree(self) -> None:
        current = self.group()
        self.tree.blockSignals(True)
        self.tree.clear()
        top = QTreeWidgetItem([ALL_GROUPS])
        top.setData(0, GROUP_ROLE, "")
        top.setIcon(0, icon("vault", active_tokens().muted))
        self.tree.addTopLevelItem(top)
        items = {"": top}
        for group in groups_of(list(self._entries)):
            parent_name, _, leaf = group.rpartition(GROUP_SEPARATOR)
            item = QTreeWidgetItem(items[parent_name], [leaf])
            item.setData(0, GROUP_ROLE, group)
            item.setIcon(0, icon("folder-open", active_tokens().muted))
            items[group] = item
        self.tree.expandAll()
        self.tree.setCurrentItem(items.get(current, top))
        self.tree.blockSignals(False)

    def group(self) -> str:
        item = self.tree.currentItem()
        return str(item.data(0, GROUP_ROLE) or "") if item else ""

    def visible_names(self) -> list[str]:
        matched = self._matcher(self._entries, self.search.text())
        return [name for name in matched if in_group(name, self.group())]

    def _fill_table(self) -> None:
        names = self.visible_names()
        self.table.setRowCount(len(names))
        for row, name in enumerate(names):
            for column, text in enumerate(entry_row(name, self._entries[name])):
                self.table.setItem(row, column, QTableWidgetItem(text))
        self._changed()

    def selected(self) -> str | None:
        rows = self.table.selectionModel().selectedRows()
        item = self.table.item(rows[0].row(), 0) if rows else None
        return item.text() if item else None

    def select(self, name: str) -> bool:
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None and item.text() == name:
                self.table.selectRow(row)
                return True
        return False

    def entry(self, name: str) -> VaultEntry | None:
        return self._entries.get(name)

    def count(self) -> int:
        return len(self._entries)
