from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QGridLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import CA_ROLES, CertRole, CertStatus
from oyster_pki.facade.note_actions import preview
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.gui.constants import DETAIL_MIN_WIDTH
from oyster_pki.gui.copy_support import enable_copy
from oyster_pki.gui.icons import icon
from oyster_pki.gui.pages.cert_actions import CertActions
from oyster_pki.gui.pages.cert_filter_bar import CertFilterBar
from oyster_pki.gui.pages.cert_filters import (
    COL_NOTE,
    SORT_COLUMNS,
    days_left,
    sort_key,
    visible_slugs,
)
from oyster_pki.gui.pages.cert_note import NoteEditor, note_tooltip
from oyster_pki.gui.theme import SPACE_L, SPACE_S, SPACE_XXL, active_tokens, mono_font
from oyster_pki.gui.widgets import BasePage, Shell, button, header, label

COLUMNS = list(SORT_COLUMNS)
SLUG_ROLE = Qt.ItemDataRole.UserRole
SORT_ROLE = Qt.ItemDataRole(Qt.ItemDataRole.UserRole + 1)
_ISSUING = {CertRole.ISSUING_SERVER, CertRole.ISSUING_CLIENT}
_PARENTS = {CertRole.ROOT, CertRole.INTERMEDIATE}
_BUTTONS = (
    ("export", "Export", ""),
    ("renew", "Renew", ""),
    ("verify", "Verify chain", ""),
    ("default", "Default issuer", ""),
    ("sub_ca", "New sub-CA", ""),
    ("seal", "Seal / unseal key", ""),
    ("folder", "Open export folder", ""),
    ("revoke", "Revoke…", "danger"),
)


class CertItem(QTreeWidgetItem):
    """Sorts by the typed key stored per column, not by the displayed text."""

    def __lt__(self, other: QTreeWidgetItem) -> bool:
        tree = self.treeWidget()
        column = tree.sortColumn() if tree is not None else 0
        mine, theirs = self.data(column, SORT_ROLE), other.data(column, SORT_ROLE)
        if mine is None or theirs is None:
            return self.text(column) < other.text(column)
        return bool(mine < theirs)


class CertificatesPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.actions_ = CertActions(shell, self)
        self.records: list[CertRecord] = []
        self.notes: dict[str, str] = {}
        self.note = NoteEditor()
        self.now = datetime.now(timezone.utc)
        self.bar = CertFilterBar()
        self.filter = self.bar.search
        self.bar.changed.connect(self._apply_filter)
        self.bar.sort_requested.connect(self._sort)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(COLUMNS)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSortingEnabled(True)
        self.tree.header().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.tree.header().sortIndicatorChanged.connect(self.bar.show_sort)
        enable_copy(self.tree)
        self.tree.currentItemChanged.connect(lambda *_: self._selection_changed())
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.detail.setFont(mono_font())
        self.detail.setMinimumWidth(DETAIL_MIN_WIDTH)
        self.buttons: dict[str, QPushButton] = {}
        self._layout()

    def _layout(self) -> None:
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(self.bar)
        left_layout.addWidget(self.tree, 1)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left)
        splitter.addWidget(self._detail_panel())
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(SPACE_XXL, SPACE_XXL, SPACE_XXL, SPACE_XXL)
        subtitle = "The whole hierarchy. Select a certificate to see details and actions."
        layout.addWidget(header("Certificates", subtitle, "browse", self.shell.dialogs))
        layout.addWidget(splitter, 1)

    def _detail_panel(self) -> QWidget:
        self.note.save_requested.connect(self._save_note)
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(SPACE_L, 0, 0, 0)
        layout.addWidget(label("Details", "heading"))
        layout.addWidget(self.detail, 1)
        layout.addWidget(self.note)
        grid = QGridLayout()
        grid.setSpacing(SPACE_S)
        for index, (key, text, variant) in enumerate(_BUTTONS):
            self.buttons[key] = button(text, variant)
            self.buttons[key].clicked.connect(self._handler(key))
            grid.addWidget(self.buttons[key], index // 2, index % 2)
        row = QHBoxLayout()
        row.addLayout(grid)
        layout.addLayout(row)
        return panel

    def _handler(self, key: str) -> Callable[[], None]:
        return lambda: self.actions_.trigger(key, self.current_slug())

    def refresh(self) -> None:
        keep = self.current_slug()
        self.tree.clear()
        self.records = records = self.shell.controller.records()
        self.notes = self.shell.controller.notes()
        self.now = datetime.now(timezone.utc)
        children: dict[str | None, list[CertRecord]] = {}
        for record in records:
            children.setdefault(record.parent_slug, []).append(record)
        known = {r.slug for r in records}
        roots = [r for r in records if r.parent_slug is None or r.parent_slug not in known]
        for record in roots:
            self.tree.addTopLevelItem(self._item(record, children))
        self.bar.set_algorithms([r.key_algo for r in records])
        self._resort()
        self.tree.expandAll()
        for column in range(len(COLUMNS)):
            self.tree.resizeColumnToContents(column)
        self.select(keep)
        self._apply_filter()

    def _item(
        self, record: CertRecord, children: dict[str | None, list[CertRecord]]
    ) -> QTreeWidgetItem:
        cells = [record.slug, record.role.value, record.key_algo, record.not_after[:10]]
        cells += [
            str(days_left(record, self.now)),
            record.status.value,
            record.key_protection.value,
        ]
        note = self.notes.get(record.slug, "")
        item = CertItem([*cells, preview(note)])
        item.setData(0, SLUG_ROLE, record.slug)
        item.setToolTip(COL_NOTE, note_tooltip(note))
        if note:
            item.setIcon(0, icon("note", active_tokens().accent))
            item.setToolTip(0, note_tooltip(note))
        for column in range(len(COLUMNS)):
            item.setData(column, SORT_ROLE, sort_key(column, record, self.now, note))
        for child in children.get(record.slug, []):
            item.addChild(self._item(child, children))
        return item

    def _resort(self) -> None:
        header = self.tree.header()
        if header.sortIndicatorSection() >= 0:
            self.tree.sortItems(header.sortIndicatorSection(), header.sortIndicatorOrder())

    def _sort(self, column: int, order: Qt.SortOrder) -> None:
        self.tree.sortByColumn(column, order)

    def items(self) -> list[QTreeWidgetItem]:
        found: list[QTreeWidgetItem] = []
        stack = _top_items(self.tree)
        while stack:
            item = stack.pop()
            found.append(item)
            stack.extend(_children(item))
        return found

    def select(self, slug: str | None) -> None:
        for item in self.items():
            if slug is not None and item.data(0, SLUG_ROLE) == slug:
                self.tree.setCurrentItem(item)
                return
        self._selection_changed()

    def current_slug(self) -> str | None:
        item = self.tree.currentItem()
        return None if item is None else str(item.data(0, SLUG_ROLE))

    def _apply_filter(self) -> None:
        filters = self.bar.filters()
        _, shown = visible_slugs(self.records, filters, self.now, self.notes)
        for item in self.items():
            item.setHidden(str(item.data(0, SLUG_ROLE)) not in shown)
        self.tree.expandAll()

    def _save_note(self, text: str) -> None:
        slug = self.current_slug()
        if slug is None:
            return
        controller = self.shell.controller

        def done(note: str) -> None:
            self.shell.notify(f"Note {'saved' if note else 'cleared'} for {slug}")
            self.refresh()

        self.shell.runner.run(lambda: controller.set_note(slug, text), done)

    def _selection_changed(self) -> None:
        slug = self.current_slug()
        record = self.shell.controller.workspace.record(slug) if slug else None
        self.detail.setPlainText(self.shell.controller.detail(slug) if slug else "")
        self.note.load(slug, self.notes.get(slug, "") if slug else "")
        for key, widget in self.buttons.items():
            widget.setEnabled(record is not None and _allowed(key, record))


def _top_items(tree: QTreeWidget) -> list[QTreeWidgetItem]:
    items = (tree.topLevelItem(i) for i in range(tree.topLevelItemCount()))
    return [item for item in items if item is not None]


def _children(item: QTreeWidgetItem) -> list[QTreeWidgetItem]:
    found = (item.child(i) for i in range(item.childCount()))
    return [child for child in found if child is not None]


def _allowed(key: str, record: CertRecord) -> bool:
    active = record.status == CertStatus.ACTIVE
    rules = {
        "default": record.role in _ISSUING and active,
        "sub_ca": record.role in _PARENTS and active,
        "seal": record.role in CA_ROLES,
        "revoke": active and record.role != CertRole.ROOT,
        "renew": active,
        "export": active,
    }
    return rules.get(key, True)
