from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtGui import QGuiApplication
from pytestqt.qtbot import QtBot

from oyster_pki.domain.constants import KeyProtection
from oyster_pki.gui.constants import Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.certificates import CertificatesPage
from oyster_pki.gui.pages.vault import VaultPage
from tests.conftest import VAULT_PASSPHRASE, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]
ROOT = "acme-root-ca"


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store").close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _vault(window: MainWindow) -> VaultPage:
    window.show_page(Page.VAULT)
    page = window.pages[Page.VAULT]
    assert isinstance(page, VaultPage)
    return page


def _create(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> VaultPage:
    page = _vault(window)
    dialogs.new_passphrases = [VAULT_PASSPHRASE]
    page.empty.action.click()
    settle(window, qtbot)
    return page


def _names(page: VaultPage) -> set[str]:
    items = (page.table.item(row, 0) for row in range(page.table.rowCount()))
    return {item.text() for item in items if item is not None}


def _select(page: VaultPage, name: str) -> None:
    for row in range(page.table.rowCount()):
        item = page.table.item(row, 0)
        if item is not None and item.text() == name:
            page.table.selectRow(row)
            return
    raise AssertionError(f"{name} not listed")


def test_create_vault_seals_root_and_lists_it(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _vault(window)
    assert page.empty.action.text() == "Create vault" and not page.toolbar.isVisibleTo(page)

    page = _create(window, dialogs, qtbot)

    assert page.toolbar.isVisibleTo(page) and page.unlocked
    assert window.controller.workspace.record(ROOT).key_protection == KeyProtection.VAULT
    assert f"ca-key/{ROOT}" in _names(page)
    page.overview.details.click()
    title, _, rows = dialogs.tables[0]
    assert title == "Vault default" and ["Sealed CA keys", ROOT] in rows


def test_secret_roundtrip_copy_and_remove(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _create(window, dialogs, qtbot)
    dialogs.fields = [{"name": "ci/token", "secret": "s3cret-token"}]
    page.menu_actions["add_secret"].trigger()
    settle(window, qtbot)
    _select(page, "ci/token")

    page.buttons["copy"].click()
    settle(window, qtbot)
    assert QGuiApplication.clipboard().text() == "s3cret-token"
    dialogs.confirms = [True]
    page.buttons["remove"].click()
    settle(window, qtbot)

    assert "ci/token" not in window.controller.vault_view().entries


def test_file_put_extract_and_check(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _create(window, dialogs, qtbot)
    source = tmp_path / "passwords.csv"
    source.write_bytes(b"alice,pw\n")
    out = tmp_path / "out.csv"
    dialogs.paths, dialogs.fields, dialogs.confirms = [source], [{"name": "sheets/a.csv"}], [True]
    page.menu_actions["add_file"].trigger()
    settle(window, qtbot)
    assert not source.exists()
    _select(page, "sheets/a.csv")
    dialogs.paths = [out]

    page.buttons["extract"].click()
    settle(window, qtbot)
    page.menu_actions["check"].trigger()
    settle(window, qtbot)

    assert out.read_bytes() == b"alice,pw\n"
    assert dialogs.infos == ["Every entry decrypted and matched."]


def test_copy_refuses_files_and_live_ca_key_removal(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _create(window, dialogs, qtbot)
    _select(page, f"ca-key/{ROOT}")

    assert not page.buttons["copy"].isEnabled()
    page.commands.copy()
    settle(window, qtbot)
    dialogs.confirms = [True]
    page.buttons["remove"].click()
    settle(window, qtbot)

    assert "not a text secret" in dialogs.errors[0]
    assert "unseal" in dialogs.errors[1]


def test_locked_vault_asks_and_unseal_from_tree(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    _create(window, dialogs, qtbot)
    window.lock()
    page = _vault(window)
    assert not page.unlocked and not page.toolbar.isVisibleTo(page)
    dialogs.passphrases = [VAULT_PASSPHRASE]
    page.empty.action.click()
    settle(window, qtbot)
    window.show_page(Page.CERTIFICATES)
    certs = window.pages[Page.CERTIFICATES]
    assert isinstance(certs, CertificatesPage)
    certs.select(ROOT)

    certs.buttons["seal"].click()
    settle(window, qtbot)

    assert dialogs.asked[0][0].startswith("vault")
    assert window.controller.workspace.record(ROOT).key_protection == KeyProtection.OWN


def test_change_vault_passphrase(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    page = _create(window, dialogs, qtbot)
    dialogs.new_passphrases = ["a brand new vault passphrase"]

    window.pages[Page.SETTINGS].security.buttons["passwd"].click()
    settle(window, qtbot)
    window.lock()
    dialogs.passphrases = [VAULT_PASSPHRASE, "a brand new vault passphrase"]
    page.empty.action.click()
    settle(window, qtbot)

    assert [retry for _, retry in dialogs.asked] == [False, True] and page.unlocked


def test_backup_then_restore_as_new_vault(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _create(window, dialogs, qtbot)
    archive = tmp_path / "vault.tar"
    dialogs.paths = [archive]
    page.menu_actions["backup"].trigger()
    settle(window, qtbot)
    assert archive.is_file()

    dialogs.paths = [archive]
    dialogs.fields = [{"name": "copy"}]
    page.menu_actions["restore"].trigger()
    settle(window, qtbot)
    assert window.controller.vaults() == ["default", "copy"]
    assert window.controller.vault_name == "copy" and not dialogs.errors
