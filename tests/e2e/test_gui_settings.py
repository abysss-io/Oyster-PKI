from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtWidgets import QLabel
from pytestqt.qtbot import QtBot

from oyster_pki.gui.constants import NAV_GROUPS, PAGE_ICONS, Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.settings import SettingsPage
from oyster_pki.gui.pages.vault import VaultPage
from tests.conftest import VAULT_PASSPHRASE, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store").close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _pages(window: MainWindow) -> tuple[VaultPage, SettingsPage]:
    vault, settings = window.pages[Page.VAULT], window.pages[Page.SETTINGS]
    assert isinstance(vault, VaultPage) and isinstance(settings, SettingsPage)
    return vault, settings


def test_settings_is_in_the_sidebar_with_a_gear() -> None:
    assert PAGE_ICONS[Page.SETTINGS] == "gear"
    assert any(Page.SETTINGS in pages for _, pages in NAV_GROUPS)


def test_vault_settings_button_opens_settings(window: MainWindow) -> None:
    vault, _ = _pages(window)
    window.show_page(Page.VAULT)

    vault.vault_buttons["settings"].click()

    assert window.stack.currentWidget() is window.pages[Page.SETTINGS]


def test_add_section_can_go_first_or_last(window: MainWindow) -> None:
    _, settings = _pages(window)
    first, last = QLabel("first"), QLabel("last")

    settings.add_section(first, first=True)
    settings.add_section(last)

    assert settings.sections.itemAt(0).widget() is first
    assert settings.sections.itemAt(settings.sections.count() - 1).widget() is last


def test_settings_disabled_without_vault_then_enabled(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    vault, settings = _pages(window)
    assert not settings.security.buttons["passwd"].isEnabled()
    assert not settings.no_vault.isHidden()

    dialogs.new_passphrases = [VAULT_PASSPHRASE]
    vault.create_button.click()
    settle(window, qtbot)

    assert settings.security.buttons["passwd"].isEnabled()
    assert settings.no_vault.isHidden()


def test_vault_empty_state_follows_vault_state(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    vault, _ = _pages(window)
    assert vault.entries.currentWidget() is vault.empty
    assert vault.empty.title.text() == "No vault yet"

    dialogs.new_passphrases = [VAULT_PASSPHRASE]
    vault.empty.action.click()
    settle(window, qtbot)
    assert (
        vault.empty.title.text() == "No entries yet" or vault.entries.currentWidget() is vault.table
    )

    vault.lock()
    assert vault.empty.title.text() == "The vault is locked"
