from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from pytestqt.qtbot import QtBot

from oyster_pki.domain.constants import CertRole, CertStatus, KeyProtection
from oyster_pki.gui.constants import Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.certificates import CertificatesPage
from oyster_pki.gui.pages.issue import IssuePage
from oyster_pki.gui.pages.new_ca import NewCAPage
from oyster_pki.gui.pages.setup import SetupPage
from tests.conftest import PASSPHRASE, VAULT_PASSPHRASE, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store", permitted_domains=("acme.lan",)).close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


@pytest.fixture
def empty(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    yield from open_window(tmp_path / "fresh", dialogs, qtbot)


def _issue_page(window: MainWindow, kind: CertRole) -> IssuePage:
    window.start_issue(kind)
    page = window.pages[Page.ISSUE]
    assert isinstance(page, IssuePage)
    return page


def test_setup_creates_hierarchy_and_vault(empty: MainWindow, qtbot: QtBot) -> None:
    setup = empty.setup
    assert isinstance(setup, SetupPage) and empty.root_stack.currentWidget() is setup
    setup.organization.setText("Acme")
    setup.country.setText("de")
    setup.domains.setText("acme.lan, corp.example")
    for edit, value in ((setup.passphrase, PASSPHRASE), (setup.confirm, PASSPHRASE)):
        edit.setText(value)
    setup.vault_passphrase.setText(VAULT_PASSPHRASE)
    setup.vault_confirm.setText(VAULT_PASSPHRASE)

    setup.create_button.click()
    settle(empty, qtbot)

    assert empty.root_stack.currentIndex() == 1
    root = empty.controller.workspace.record("acme-root-ca")
    assert root.key_protection == KeyProtection.VAULT
    assert empty.controller.stats().cas == 4
    assert setup.passphrase.text() == ""


def test_setup_rejects_mismatched_passphrases(empty: MainWindow, dialogs: FakeDialogs) -> None:
    empty.setup.organization.setText("Acme")
    empty.setup.passphrase.setText(PASSPHRASE)
    empty.setup.confirm.setText("something else entirely")

    empty.setup.create_button.click()

    assert dialogs.errors == ["The CA passphrases don't match"]
    assert empty.root_stack.currentWidget() is empty.setup


def test_issue_server_asks_passphrase_once(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _issue_page(window, CertRole.SERVER)
    page.names.setText("api.acme.lan 10.0.0.5")
    dialogs.passphrases = [PASSPHRASE]

    page.preview()
    settle(window, qtbot)
    assert "api-acme-lan" in page.summary.text() and page.summary_card.isVisibleTo(page)
    page.issue()
    settle(window, qtbot)

    title, body, secret = dialogs.results[-1]
    assert title == "Certificate issued" and "fullchain.pem" in body and secret is None
    assert len(dialogs.asked) == 1
    assert window.controller.workspace.record("api-acme-lan").status == CertStatus.ACTIVE


def test_issue_client_shows_password_and_retries_wrong_passphrase(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _issue_page(window, CertRole.CLIENT)
    page.names.setText("alice@acme.lan")
    dialogs.passphrases = ["wrong passphrase!!", PASSPHRASE]

    page.issue()
    settle(window, qtbot)

    assert [retry for _, retry in dialogs.asked] == [False, True]
    assert dialogs.results[-1][2]
    assert not dialogs.errors


def test_cancelled_passphrase_does_nothing(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _issue_page(window, CertRole.SERVER)
    page.names.setText("x.acme.lan")

    page.issue()
    settle(window, qtbot)

    assert dialogs.results == [] and dialogs.errors == []
    assert window.root_stack.isEnabled()


def test_policy_errors_are_reported(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    page = _issue_page(window, CertRole.SERVER)
    page.names.setText("evil.example.com")

    page.preview()
    settle(window, qtbot)

    assert dialogs.errors and "acme.lan" in dialogs.errors[0]


def test_certificates_tree_actions(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    page = _issue_page(window, CertRole.SERVER)
    page.names.setText("web.acme.lan")
    dialogs.passphrases = [PASSPHRASE]
    page.issue()
    settle(window, qtbot)
    window.show_page(Page.CERTIFICATES)
    certs = window.pages[Page.CERTIFICATES]
    assert isinstance(certs, CertificatesPage)
    assert {"acme-root-ca", "web-acme-lan"} <= {i.text(0) for i in certs.items()}

    certs.select("web-acme-lan")
    assert "web.acme.lan" in certs.detail.toPlainText()
    assert not certs.buttons["sub_ca"].isEnabled() and certs.buttons["revoke"].isEnabled()
    certs.buttons["verify"].click()
    settle(window, qtbot)
    dialogs.choices, dialogs.confirms = ["superseded"], [True]
    certs.buttons["revoke"].click()
    settle(window, qtbot)

    assert dialogs.infos == ["The chain of web-acme-lan is valid."]
    assert window.controller.workspace.record("web-acme-lan").status == CertStatus.REVOKED
    assert not certs.buttons["revoke"].isEnabled()


def test_filter_hides_non_matching(window: MainWindow) -> None:
    window.show_page(Page.CERTIFICATES)
    certs = window.pages[Page.CERTIFICATES]
    assert isinstance(certs, CertificatesPage)

    certs.filter.setText("client")

    visible = {i.text(0) for i in certs.items() if not i.isHidden()}
    assert "acme-client-ca" in visible and "acme-server-ca" not in visible


def test_new_sub_ca_reuses_parent_passphrase(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    window.start_new_ca("acme-intermediate-ca")
    page = window.pages[Page.NEW_CA]
    assert isinstance(page, NewCAPage)
    assert page.parent_box.currentData() == "acme-intermediate-ca"
    page.name.setText("Lab Server")
    dialogs.passphrases = [PASSPHRASE]

    page.submit()
    settle(window, qtbot)

    assert dialogs.results[-1][0] == "Certificate authority created"
    assert window.controller.workspace.record("lab-server").role == CertRole.ISSUING_SERVER


def test_lock_forgets_passphrases(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    page = _issue_page(window, CertRole.SERVER)
    dialogs.passphrases = [PASSPHRASE, PASSPHRASE]
    for name in ("a.acme.lan", "b.acme.lan"):
        page.names.setText(name)
        page.issue()
        settle(window, qtbot)
        window.lock()

    assert len(dialogs.asked) == 2


def test_help_and_about(window: MainWindow, dialogs: FakeDialogs) -> None:
    window.about()
    window.show_page(Page.DASHBOARD)

    assert dialogs.infos and "Oyster" in dialogs.infos[0]
    assert window.pages[Page.DASHBOARD].isVisible()
