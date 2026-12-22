from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QSplitter,
    QStackedWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.vault import VaultEntry
from oyster_pki.gui.icons import icon
from oyster_pki.gui.pages.vault_empty import COMPACT_HINT_WIDTH, EmptyState
from oyster_pki.gui.pages.vault_table import TABLE_MIN_WIDTH, EntryTable
from oyster_pki.gui.theme import SPACE_M, SPACE_S, active_tokens

ALL_GROUPS = "All entries"
GROUP_SEPARATOR = "/"
TREE_MIN_WIDTH = 144
TREE_MAX_WIDTH = 240
WIDE_FROM = 760
GROUP_BOX_WIDTH = 176
PANE_SIZES = (168, 400, 360)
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
    """Search, groups, entry table and a details pane; the page owns the data.

    Groups are a tree when there is room and a drop-down next to the search box when not.
    """

    selection_changed = Signal()
    activated = Signal()

    def __init__(self, matcher: Matcher, detail: QWidget) -> None:
        super().__init__()
        self._matcher = matcher
        self._entries: dict[str, VaultEntry] = {}
        self._groups: dict[str, QTreeWidgetItem] = {}
        self._quiet = False
        self.search = self._search_box()
        self.group_box = QComboBox()
        self.group_box.setAccessibleName("Group")
        self.group_box.setFixedWidth(GROUP_BOX_WIDTH)
        self.group_box.activated.connect(self._pick_group)
        self.tree = self._tree()
        self.table = EntryTable()
        self.table.itemSelectionChanged.connect(self._changed)
        self.table.itemDoubleClicked.connect(lambda _: self.activated.emit())
        self.no_match = EmptyState("search", COMPACT_HINT_WIDTH)
        self.no_match.show_message("No matches", "Try fewer words or another group.")
        self.results = QStackedWidget()
        self.results.addWidget(self.table)
        self.results.addWidget(self.no_match)
        self.results.setMinimumWidth(TABLE_MIN_WIDTH)
        self._build(detail)

    def _search_box(self) -> QLineEdit:
        edit = QLineEdit()
        edit.setPlaceholderText("Search names, users, URLs and tags")
        edit.setAccessibleName("Search entries")
        edit.setClearButtonEnabled(True)
        edit.addAction(
            icon("search", active_tokens().muted), QLineEdit.ActionPosition.LeadingPosition
        )
        edit.textChanged.connect(self._fill_table)
        return edit

    def _tree(self) -> QTreeWidget:
        tree = QTreeWidget()
        tree.setHeaderHidden(True)
        tree.setRootIsDecorated(False)
        tree.setIndentation(SPACE_M)
        tree.setMinimumWidth(TREE_MIN_WIDTH)
        tree.setMaximumWidth(TREE_MAX_WIDTH)
        tree.setAccessibleName("Groups")
        tree.currentItemChanged.connect(lambda *_: self._group_changed())
        return tree

    def _build(self, detail: QWidget) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_M)
        bar = QHBoxLayout()
        bar.setSpacing(SPACE_S)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.group_box)
        layout.addLayout(bar)
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setHandleWidth(SPACE_M)
        self.splitter.setChildrenCollapsible(False)
        for index, (pane, stretch) in enumerate(((self.tree, 0), (self.results, 2), (detail, 1))):
            self.splitter.addWidget(pane)
            self.splitter.setStretchFactor(index, stretch)
        self.splitter.setSizes(list(PANE_SIZES))
        layout.addWidget(self.splitter, 1)
        self._set_wide(False)

    def _set_wide(self, wide: bool) -> None:
        self.tree.setVisible(wide)
        self.group_box.setVisible(not wide)

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._set_wide(self.width() >= WIDE_FROM)

    def _changed(self) -> None:
        if not self._quiet:
            self.selection_changed.emit()

    def set_entries(self, entries: dict[str, VaultEntry], select: str | None = None) -> None:
        keep = select or self.selected()
        self._quiet = True
        self._entries = dict(entries)
        self._fill_groups()
        self._fill_table()
        if keep:
            self.select(keep)
        self._quiet = False
        self.selection_changed.emit()

    def clear(self) -> None:
        self.set_entries({})

    def _fill_groups(self) -> None:
        current = self.group()
        self.tree.blockSignals(True)
        self.tree.clear()
        self.group_box.clear()
        top = self._group_item(ALL_GROUPS, "", "vault")
        self.tree.addTopLevelItem(top)
        items = {"": top}
        self._groups = items
        for group in groups_of(list(self._entries)):
            parent_name, _, leaf = group.rpartition(GROUP_SEPARATOR)
            items[group] = self._group_item(leaf, group, "folder-open")
            items[parent_name].addChild(items[group])
        self.tree.expandAll()
        self.tree.setCurrentItem(items.get(current, top))
        self.tree.blockSignals(False)
        self._sync_group_box()

    def _group_item(self, text: str, group: str, icon_name: str) -> QTreeWidgetItem:
        item = QTreeWidgetItem([text])
        item.setData(0, GROUP_ROLE, group)
        item.setIcon(0, icon(icon_name, active_tokens().muted))
        item.setToolTip(0, group or text)
        self.group_box.addItem(group or text, group)
        return item

    def _pick_group(self, index: int) -> None:
        self.tree.setCurrentItem(self._groups[str(self.group_box.itemData(index) or "")])

    def _sync_group_box(self) -> None:
        self.group_box.setCurrentIndex(max(0, self.group_box.findData(self.group())))

    def _group_changed(self) -> None:
        self._sync_group_box()
        self._fill_table()

    def group(self) -> str:
        item = self.tree.currentItem()
        return str(item.data(0, GROUP_ROLE) or "") if item else ""

    def visible_names(self) -> list[str]:
        matched = self._matcher(self._entries, self.search.text())
        return [name for name in matched if in_group(name, self.group())]

    def _fill_table(self) -> None:
        names = self.visible_names()
        self.table.show_entries(names, self._entries)
        self.results.setCurrentWidget(self.table if names else self.no_match)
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
