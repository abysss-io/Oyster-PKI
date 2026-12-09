from __future__ import annotations

from PySide6.QtCore import QModelIndex, QPoint, Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QAbstractItemView, QMenu

from oyster_pki.gui.clipboard import copy_text

CELL_SEPARATOR = "\t"


def cell_text(index: QModelIndex) -> str:
    value = index.data(Qt.ItemDataRole.DisplayRole)
    return "" if value is None else str(value)


def row_text(index: QModelIndex) -> str:
    model = index.model()
    parent = index.parent()
    columns = range(model.columnCount(parent))
    return CELL_SEPARATOR.join(cell_text(model.index(index.row(), c, parent)) for c in columns)


def copy_menu(view: QAbstractItemView, index: QModelIndex) -> QMenu | None:
    if not index.isValid():
        return None
    menu = QMenu(view)
    menu.addAction("Copy value", lambda: copy_text(cell_text(index)))
    menu.addAction("Copy row", lambda: copy_text(row_text(index)))
    return menu


def enable_copy(view: QAbstractItemView) -> None:
    """Ctrl+C copies the current row; the context menu copies the clicked value or row."""
    view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    view.customContextMenuRequested.connect(lambda pos: _show_menu(view, pos))
    shortcut = QShortcut(QKeySequence.StandardKey.Copy, view)
    shortcut.setContext(Qt.ShortcutContext.WidgetShortcut)
    shortcut.activated.connect(lambda: _copy_current(view))


def _show_menu(view: QAbstractItemView, pos: QPoint) -> None:
    menu = copy_menu(view, view.indexAt(pos))
    if menu is not None:
        menu.exec(view.viewport().mapToGlobal(pos))


def _copy_current(view: QAbstractItemView) -> None:
    index = view.currentIndex()
    if index.isValid():
        copy_text(row_text(index))
