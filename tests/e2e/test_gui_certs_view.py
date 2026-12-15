from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel, QTreeWidget
from pytestqt.qtbot import QtBot

from oyster_pki.gui.constants import Page
from oyster_pki.gui.copy_support import copy_menu, enable_copy, row_text
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.cert_filters import RoleGroup
from oyster_pki.gui.pages.certificates import SORT_ROLE, CertificatesPage, CertItem
from oyster_pki.gui.sidebar import ElidedLabel, workspace_name
from oyster_pki.gui.widgets import label
from tests.conftest import make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store", permitted_domains=("acme.lan",)).close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _certs(window: MainWindow) -> CertificatesPage:
    window.show_page(Page.CERTIFICATES)
    page = window.pages[Page.CERTIFICATES]
    assert isinstance(page, CertificatesPage)
    return page


def _visible(page: CertificatesPage) -> set[str]:
    return {i.text(0) for i in page.items() if not i.isHidden()}


def test_workspace_name_is_last_part_with_root_fallback(tmp_path: Path) -> None:
    assert workspace_name(str(tmp_path / "store")) == "store"
    assert workspace_name(str(Path(tmp_path.anchor))) == str(Path(tmp_path.anchor))


def test_sidebar_shows_name_and_opens_folder(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[QUrl] = []
    monkeypatch.setattr(QDesktopServices, "openUrl", lambda url: opened.append(url) or True)
    sidebar = window.sidebar
    full = str(window.controller.root)

    assert isinstance(sidebar.workspace, ElidedLabel)
    assert sidebar.workspace.full_text == "store"
    assert sidebar.workspace.toolTip() == full
    assert full in sidebar.workspace.accessibleName()
    assert sidebar.folder_button.isEnabled()
    sidebar.folder_button.click()
    assert opened == [QUrl.fromLocalFile(full)]


def test_sidebar_folder_button_without_workspace_is_disabled(window: MainWindow) -> None:
    window.sidebar.set_session(0, "")
    assert not window.sidebar.folder_button.isEnabled()
    window.sidebar.open_workspace()


def test_header_click_sorts_numbers_and_keeps_hierarchy(window: MainWindow) -> None:
    page = _certs(window)
    column = 4
    page.tree.sortByColumn(column, Qt.SortOrder.AscendingOrder)

    for parent in page.items():
        days = [float(parent.child(i).data(column, SORT_ROLE)) for i in range(parent.childCount())]
        assert days == sorted(days)
    page.tree.sortByColumn(column, Qt.SortOrder.DescendingOrder)
    top = page.tree.topLevelItem(0)
    assert top is not None and top.childCount() > 0


def test_item_sort_uses_typed_keys_not_text(qtbot: QtBot) -> None:
    tree = QTreeWidget()
    qtbot.addWidget(tree)
    tree.setColumnCount(1)
    for text, key in (("120", 120.0), ("12", 12.0), ("9", 9.0)):
        item = CertItem([text])
        item.setData(0, SORT_ROLE, key)
        tree.addTopLevelItem(item)
    tree.sortItems(0, Qt.SortOrder.AscendingOrder)
    assert [tree.topLevelItem(i).text(0) for i in range(3)] == ["9", "12", "120"]  # type: ignore[union-attr]
    plain = [CertItem(["b"]), CertItem(["a"])]
    assert plain[1] < plain[0]


def test_sort_control_drives_tree_and_header_syncs_control(window: MainWindow) -> None:
    page = _certs(window)
    page.bar.sort_by.setCurrentIndex(1)
    assert page.tree.header().sortIndicatorSection() == 1
    page.bar.order.click()
    assert page.tree.header().sortIndicatorOrder() == Qt.SortOrder.DescendingOrder
    page.tree.header().setSortIndicator(3, Qt.SortOrder.AscendingOrder)
    assert page.bar.sort_by.currentIndex() == 3


def test_advanced_filters_combine_keep_ancestors_and_clear(window: MainWindow) -> None:
    page = _certs(window)
    everything = _visible(page)
    page.bar.toggle.click()
    assert not page.bar.advanced.isHidden()

    page.bar.role.setCurrentIndex(page.bar.role.findData(RoleGroup.ISSUING.value))
    shown = _visible(page)
    assert "acme-client-ca" in shown and "acme-root-ca" in shown
    assert all(
        not i.isHidden() or i.parent() is None or i.parent().isExpanded() for i in page.items()
    )

    page.filter.setText("zzz-no-match")
    assert _visible(page) == set()
    page.bar.clear_button.click()
    assert _visible(page) == everything
    assert not page.bar.filters().active


def test_expiry_and_status_filters(window: MainWindow) -> None:
    page = _certs(window)
    page.bar.within.setValue(1)
    assert _visible(page) == set()
    page.bar.within.setValue(0)
    page.bar.status.setCurrentIndex(page.bar.status.findData("revoked"))
    assert _visible(page) == set()
    page.bar.clear()
    assert page.bar.algo.count() > 1


def test_copy_menu_and_shortcut_copy_values(window: MainWindow, qtbot: QtBot) -> None:
    page = _certs(window)
    first = page.tree.topLevelItem(0)
    assert first is not None
    page.tree.setCurrentItem(first)
    index = page.tree.indexFromItem(first, 1)
    menu = copy_menu(page.tree, index)
    assert menu is not None
    assert [a.text() for a in menu.actions()] == ["Copy value", "Copy row"]
    menu.actions()[0].trigger()
    assert QGuiApplication.clipboard().text() == first.text(1)
    menu.actions()[1].trigger()
    assert QGuiApplication.clipboard().text() == row_text(index)
    assert row_text(index).count("\t") == page.tree.columnCount() - 1

    QGuiApplication.clipboard().clear()
    page.tree.setFocus()
    QTest.keyClick(page.tree, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    assert QGuiApplication.clipboard().text() == row_text(index)
    assert copy_menu(page.tree, page.tree.indexFromItem(page.tree.invisibleRootItem())) is None


def test_enable_copy_on_dashboard_table_and_selectable_labels(window: MainWindow) -> None:
    dashboard = window.pages[Page.DASHBOARD]
    assert dashboard.expiring.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu  # type: ignore[attr-defined]
    enable_copy(dashboard.expiring)  # type: ignore[attr-defined]
    stat = dashboard.values["total"]  # type: ignore[attr-defined]
    assert stat.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse
    assert label("x").textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByKeyboard
    plain = label("brand", "brand", selectable=False)
    assert not plain.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse
    assert isinstance(plain, QLabel)


def test_note_editor_saves_shows_column_and_filters(window: MainWindow, qtbot: QtBot) -> None:
    page = _certs(window)
    note_column = page.tree.columnCount() - 1
    assert page.tree.headerItem().text(note_column) == "Note"
    assert not page.note.edit.isEnabled() or page.current_slug() is not None

    root = next(i for i in page.items() if i.parent() is None)
    slug = root.text(0)
    page.select(slug)
    assert page.note.edit.isEnabled() and not page.note.save.isEnabled()
    page.note.edit.setPlainText("<b>owner</b>: ops\nsecond line")
    assert page.note.save.isEnabled() and page.note.revert.isEnabled()
    page.note.save.click()
    settle(window, qtbot)

    item = next(i for i in page.items() if i.text(0) == slug)
    assert item.text(note_column) == "<b>owner</b>: ops…"
    assert item.toolTip(note_column) == "<p>&lt;b&gt;owner&lt;/b&gt;: ops<br>second line</p>"
    assert "note        <b>owner</b>: ops" in page.detail.toPlainText()
    assert not page.note.save.isEnabled()

    page.filter.setText("second LINE")
    assert _visible(page) == {slug}
    page.filter.clear()

    page.note.edit.setPlainText("x" * 2001)
    assert not page.note.save.isEnabled() and "too long" in page.note.count.text()
    page.note.revert.click()
    assert page.note.text() == "<b>owner</b>: ops\nsecond line"
    page.note.edit.setPlainText("")
    page.note.save.click()
    settle(window, qtbot)
    assert next(i for i in page.items() if i.text(0) == slug).text(note_column) == ""


def test_note_tooltip_is_escaped() -> None:
    from oyster_pki.gui.pages.cert_note import note_tooltip

    assert note_tooltip('<img src="x">\nok') == "<p>&lt;img src=&quot;x&quot;&gt;<br>ok</p>"
    assert note_tooltip("") == ""
