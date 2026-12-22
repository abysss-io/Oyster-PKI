from __future__ import annotations

from collections.abc import Iterator
from datetime import date
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QCheckBox, QTableWidgetItem
from pytestqt.qtbot import QtBot

from oyster_pki.domain.constants import DEFAULT_VAULT, KeyProtection
from oyster_pki.domain.records import Record
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.gui.constants import Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.certificates import CertificatesPage
from oyster_pki.gui.pages.settings import SettingsPage
from oyster_pki.gui.pages.vault import VaultPage
from oyster_pki.gui.record_dialog import RecordDialog, TableDialog
from tests.conftest import VAULT_PASSPHRASE, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]
ROOT = "acme-root-ca"
NAME = "Servers/db primary"
OTP = "JBSWY3DPEHPK3PXP"


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store").close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _page(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> VaultPage:
    window.show_page(Page.VAULT)
    page = window.pages[Page.VAULT]
    assert isinstance(page, VaultPage)
    dialogs.new_passphrases = [VAULT_PASSPHRASE]
    page.empty.action.click()
    settle(window, qtbot)
    return page


def _form(password: str, original: str | None = None, **extra: object) -> RecordForm:
    values: dict[str, object] = {
        "username": "admin",
        "password": password,
        "url": "https://db.acme.lan",
        "tags": ["prod"],
        "otp": OTP,
        **extra,
    }
    return RecordForm(NAME, values, original)


def _add_record(page: VaultPage, window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    dialogs.record_forms = [lambda name, record: _form("first-password")]
    page.new_button.click()
    settle(window, qtbot)


def test_record_create_detail_copy_and_edit(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _page(window, dialogs, qtbot)
    _add_record(page, window, dialogs, qtbot)
    settle(window, qtbot)

    assert page.selected_entry() == NAME and page.detail.record is not None
    assert page.detail.otp_label.text().endswith("s)")
    page.records.copy_value("Password", page.detail.record.password)
    assert QGuiApplication.clipboard().text() == "first-password"

    seen: list[Record | None] = []

    def edit(name: str, record: Record | None) -> RecordForm:
        seen.append(record)
        return _form("second-password", original=name)

    dialogs.record_forms = [edit]
    page.buttons["edit"].click()
    settle(window, qtbot)
    settle(window, qtbot)

    assert seen[0] is not None and seen[0].password == "first-password"
    assert window.controller.record(NAME).password == "second-password"
    assert page.detail.history.count() == 1


def test_attachments_history_and_journal(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _page(window, dialogs, qtbot)
    _add_record(page, window, dialogs, qtbot)
    settle(window, qtbot)
    key = tmp_path / "id_ed25519"
    key.write_bytes(b"KEY")
    dialogs.paths = [key]
    page.detail.buttons["add"].click()
    settle(window, qtbot)
    settle(window, qtbot)
    assert page.detail.files.count() == 1

    page.detail.files.setCurrentRow(0)
    dialogs.paths = [tmp_path / "out.key"]
    page.detail.buttons["save"].click()
    settle(window, qtbot)
    assert (tmp_path / "out.key").read_bytes() == b"KEY"

    page.detail.history.setCurrentRow(0)
    page.detail.buttons["view"].click()
    settle(window, qtbot)
    dialogs.confirms = [True]
    page.detail.buttons["restore"].click()
    settle(window, qtbot)
    settle(window, qtbot)
    assert window.controller.record(NAME).attachments == ()

    page.menu_actions["journal"].trigger()
    settle(window, qtbot)
    titles = [t[0] for t in dialogs.tables]
    assert "version #1" in titles[0] and titles[1].startswith("Journal of vault default")
    assert any(row[1] == "restored" for row in dialogs.tables[1][2])


def test_search_and_group_tree_filter(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _page(window, dialogs, qtbot)
    _add_record(page, window, dialogs, qtbot)
    settle(window, qtbot)

    page.browser.search.setText("prod admin")
    assert page.browser.visible_names() == [NAME]
    page.browser.search.setText("no-such-thing")
    assert page.table.rowCount() == 0
    page.browser.search.clear()
    groups = [page.browser.tree.topLevelItem(0).child(i).text(0) for i in range(2)]
    assert sorted(groups) == ["Servers", "ca-key"]
    servers = next(
        page.browser.tree.topLevelItem(0).child(i)
        for i in range(2)
        if page.browser.tree.topLevelItem(0).child(i).text(0) == "Servers"
    )
    page.browser.tree.setCurrentItem(servers)
    assert page.browser.visible_names() == [NAME]


def test_named_vault_switch_and_delete(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _page(window, dialogs, qtbot)
    dialogs.fields = [{"name": "passwords"}]
    dialogs.new_passphrases = ["passwords vault passphrase"]
    page.menu_actions["new_vault"].trigger()
    settle(window, qtbot)
    settle(window, qtbot)

    assert window.controller.vault_name == "passwords" and page.unlocked
    assert [page.overview.picker.itemText(i) for i in range(2)] == [DEFAULT_VAULT, "passwords"]
    assert f"ca-key/{ROOT}" not in page.browser.visible_names()
    page.commands.select_vault(DEFAULT_VAULT)
    assert not page.unlocked and window.controller.vault_name == DEFAULT_VAULT
    page.commands.select_vault("passwords")

    dialogs.confirms = [True]
    page.menu_actions["delete_vault"].trigger()
    settle(window, qtbot)
    assert window.controller.vaults() == [DEFAULT_VAULT]
    assert window.controller.workspace.record(ROOT).key_protection == KeyProtection.VAULT


def test_unsafe_url_is_refused(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    page = _page(window, dialogs, qtbot)
    page.records.open_url("file:///etc/passwd")
    assert "Only web links" in dialogs.errors[0]


def test_record_dialog_builds_form_and_validates(qtbot: QtBot, window: MainWindow) -> None:
    controller = window.controller
    tools = (controller.generate_password, controller.password_strength, controller.check_record)
    record = Record(username="bob", password="pw", tags=("a",), expires=date(2031, 5, 6))
    dialog = RecordDialog(None, NAME, record, tools)
    qtbot.addWidget(dialog)

    dialog.password.generate()
    assert len(dialog.password.text()) == 24 and "bits" in dialog.password.strength.text()
    dialog.fields.insertRow(0)
    dialog.fields.setItem(0, 0, QTableWidgetItem("PIN"))
    dialog.fields.setItem(0, 1, QTableWidgetItem("1234"))
    box = QCheckBox()
    box.setChecked(True)
    dialog.fields.setCellWidget(0, 2, box)
    form = dialog.form()
    assert form.original == NAME and form.values["expires"] == date(2031, 5, 6)
    assert form.values["fields"] == [{"name": "PIN", "value": "1234", "protected": True}]

    dialog.otp.setText("not base32 !")
    dialog.accept()
    assert dialog.problem.isVisibleTo(dialog) and "OTP" in dialog.problem.text()
    for key in dialog.password.classes.values():
        key.setChecked(False)
    dialog.password.generate()
    assert "class" in dialog.password.strength.text()


def test_table_dialog_lists_rows(qtbot: QtBot) -> None:
    dialog = TableDialog(None, "t", ["a", "b"], [["1", "2"]])
    qtbot.addWidget(dialog)
    assert dialog.windowTitle() == "t"


def test_seal_from_certificates_asks_for_the_vault(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _page(window, dialogs, qtbot)
    window.controller.create_named_vault("lab", "lab vault passphrase x")
    page.refresh()
    certs = window.pages[Page.CERTIFICATES]
    assert isinstance(certs, CertificatesPage)
    actions = certs.actions_
    actions.do_seal(ROOT)
    settle(window, qtbot)
    dialogs.choices = ["lab"]
    actions.do_seal(ROOT)
    settle(window, qtbot)

    assert window.controller.key_vault_of(ROOT) == "lab"
    window.show_page(Page.SETTINGS)
    settings = window.pages[Page.SETTINGS]
    assert isinstance(settings, SettingsPage)
    assert settings.vault_chip.text() == "vault lab"
