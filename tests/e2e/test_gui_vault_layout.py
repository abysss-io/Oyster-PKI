from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QPushButton
from pytestqt.qtbot import QtBot

from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.gui.constants import WINDOW_MIN_SIZE, WINDOW_SIZE, Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.vault import VaultPage
from oyster_pki.gui.theme import THEMES, stylesheet
from tests.conftest import VAULT_PASSPHRASE, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]
WIDE_BUTTONS = "QPushButton { min-width: 112px; }"
RECORD, SECRET, CA_KEY = "Servers/db", "ci/token", "ca-key/acme-root-ca"


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store").close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


@pytest.fixture
def page(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> VaultPage:
    window.show()
    window.show_page(Page.VAULT)
    vault = window.pages[Page.VAULT]
    assert isinstance(vault, VaultPage)
    dialogs.new_passphrases = [VAULT_PASSPHRASE]
    vault.empty.action.click()
    settle(window, qtbot)
    window.controller.vault_put_secret(SECRET, "tok")
    record = {"username": "admin", "password": "pw", "url": "https://db.acme.lan/" + "x" * 120}
    window.controller.save_record_form(RecordForm(RECORD, record))
    vault.show_entries(window.controller.vault_view())
    settle(window, qtbot)
    return vault


def _pick(page: VaultPage, name: str, window: MainWindow, qtbot: QtBot) -> None:
    assert page.browser.select(name)
    settle(window, qtbot)


def _shown(page: VaultPage) -> set[str]:
    return {key for key, item in page.buttons.items() if item.isVisibleTo(page)}


@pytest.mark.parametrize("size", [WINDOW_MIN_SIZE, WINDOW_SIZE])
def test_no_button_is_clipped(
    page: VaultPage, window: MainWindow, qtbot: QtBot, size: tuple[int, int]
) -> None:
    window.resize(*size)
    _pick(page, RECORD, window, qtbot)

    visible = [item for item in page.findChildren(QPushButton) if item.isVisible()]
    clipped = [item.text() for item in visible if item.width() < item.minimumSizeHint().width()]

    assert visible and clipped == []


@pytest.mark.parametrize("size", [WINDOW_MIN_SIZE, WINDOW_SIZE])
def test_wide_entry_buttons_wrap(
    page: VaultPage, window: MainWindow, qtbot: QtBot, size: tuple[int, int]
) -> None:
    page.detail.setStyleSheet(WIDE_BUTTONS)
    window.resize(*size)
    _pick(page, RECORD, window, qtbot)

    row = [page.buttons[key] for key in ("edit", "extract", "remove")]
    needed = sum(item.sizeHint().width() for item in row)

    assert needed > page.detail.width()
    assert all(item.width() >= item.minimumSizeHint().width() for item in row)
    assert all(item.geometry().right() <= page.detail.content.width() for item in row)
    assert row[-1].geometry().bottom() < page.detail.tabs.geometry().top()


def test_groups_move_to_a_dropdown_when_narrow(
    page: VaultPage, window: MainWindow, qtbot: QtBot
) -> None:
    browser = page.browser
    window.resize(*WINDOW_SIZE)
    settle(window, qtbot)
    assert browser.tree.isVisible() and not browser.group_box.isVisible()

    window.resize(*WINDOW_MIN_SIZE)
    settle(window, qtbot)
    assert browser.group_box.isVisible() and not browser.tree.isVisible()
    index = browser.group_box.findText("Servers")
    browser.group_box.setCurrentIndex(index)
    browser.group_box.activated.emit(index)

    assert browser.group() == "Servers" and browser.visible_names() == [RECORD]


def test_actions_and_tabs_follow_the_entry_kind(
    page: VaultPage, window: MainWindow, qtbot: QtBot
) -> None:
    tabs = page.detail.tabs
    _pick(page, RECORD, window, qtbot)
    assert _shown(page) == {"edit", "extract", "remove"} and tabs.isTabVisible(1)

    _pick(page, SECRET, window, qtbot)
    assert _shown(page) == {"copy", "extract", "remove"} and not tabs.isTabVisible(1)

    _pick(page, CA_KEY, window, qtbot)
    assert _shown(page) == {"extract", "remove"} and not tabs.isTabVisible(2)


def test_row_buttons_need_a_selected_row(page: VaultPage, window: MainWindow, qtbot: QtBot) -> None:
    _pick(page, RECORD, window, qtbot)

    assert page.detail.buttons["add"].isEnabled()
    assert not any(page.detail.buttons[k].isEnabled() for k in ("save", "detach", "view"))


def test_search_without_matches_says_so_and_clears_details(
    page: VaultPage, window: MainWindow, qtbot: QtBot
) -> None:
    _pick(page, RECORD, window, qtbot)
    page.browser.search.setText("no-such-entry")
    settle(window, qtbot)

    assert page.browser.results.currentWidget() is page.browser.no_match
    assert page.detail.name == "" and _shown(page) == set()


def test_details_never_show_another_entry_while_busy(
    page: VaultPage, window: MainWindow, qtbot: QtBot
) -> None:
    _pick(page, RECORD, window, qtbot)
    window.runner.busy = True
    page.browser.select(SECRET)
    window.runner.busy = False

    assert page.selected_entry() == SECRET and page.detail.name == ""


def test_arrow_keys_keep_working_after_a_record_loads(
    page: VaultPage, window: MainWindow, qtbot: QtBot
) -> None:
    window.activateWindow()
    _pick(page, CA_KEY, window, qtbot)
    page.table.setFocus()
    assert page.table.currentRow() == 1

    qtbot.keyClick(page.table, Qt.Key.Key_Up)
    assert window.runner.busy
    settle(window, qtbot)

    assert page.detail.name == RECORD
    assert QApplication.focusWidget() is page.table


@pytest.mark.parametrize("name", list(THEMES))
def test_every_theme_styles_tabs_and_disabled_danger(name: str) -> None:
    sheet = stylesheet(THEMES[name])

    assert "QTabBar::tab:selected" in sheet and "QDateEdit::drop-down" in sheet
    danger = sheet.index('QPushButton[variant="danger"] {')
    assert sheet.index('QPushButton[variant="danger"]:disabled') > danger
