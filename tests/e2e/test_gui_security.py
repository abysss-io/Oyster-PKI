from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from pytestqt.qtbot import QtBot

from oyster_pki.domain.constants import CertRole, KeyProtection
from oyster_pki.domain.factors import totp_code
from oyster_pki.facade.vault_security import FactorAnswer, SplitAnswer
from oyster_pki.gui.constants import Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.dashboard import DashboardPage
from oyster_pki.gui.pages.guide import GuidePage
from oyster_pki.gui.pages.new_ca import NewCAPage
from oyster_pki.gui.pages.settings import SettingsPage
from oyster_pki.gui.pages.vault import VaultPage
from tests.conftest import PASSPHRASE, VAULT_PASSPHRASE, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle

__all__ = ["dialogs"]
ROOT = "acme-root-ca"
TEAM = [
    ("alice", "alice long passphrase"),
    ("bob", "bob long passphrase!"),
    ("carol", "carol pass 333"),
]


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store").close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _vault_page(window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot) -> VaultPage:
    window.show_page(Page.VAULT)
    page = window.pages[Page.VAULT]
    assert isinstance(page, VaultPage)
    dialogs.new_passphrases = [VAULT_PASSPHRASE]
    page.create_button.click()
    settle(window, qtbot)
    return page


def _settings(window: MainWindow) -> SettingsPage:
    page = window.pages[Page.SETTINGS]
    assert isinstance(page, SettingsPage)
    return page


def _split(window: MainWindow, page: VaultPage, dialogs: FakeDialogs, qtbot: QtBot) -> None:
    dialogs.splits = [SplitAnswer(TEAM, 2)]
    _settings(window).security.buttons["split"].click()
    settle(window, qtbot)


def test_split_vault_asks_custodians_and_retries(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _vault_page(window, dialogs, qtbot)
    _split(window, page, dialogs, qtbot)
    assert _settings(window).security.states["unlock"].text() == "2 of 3"
    window.lock()

    dialogs.factor_answers = [
        FactorAnswer(custodians={"alice": "wrong passphrase!!", "bob": TEAM[1][1]}),
        FactorAnswer(custodians={"alice": TEAM[0][1], "carol": TEAM[2][1]}),
    ]
    page.buttons["unlock"].click()
    settle(window, qtbot)

    problems = [problem for _, problem in dialogs.factor_asks]
    assert problems == ["", "Wrong passphrase for custodian alice"] and page.unlocked
    assert dialogs.factor_asks[0][0].custodians == ("alice", "bob", "carol")


def test_sealed_root_in_split_vault_signs_after_factors_and_passphrase(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _vault_page(window, dialogs, qtbot)
    assert window.controller.workspace.record(ROOT).key_protection == KeyProtection.VAULT
    _split(window, page, dialogs, qtbot)
    window.lock()
    window.start_new_ca(ROOT)
    new_ca = window.pages[Page.NEW_CA]
    assert isinstance(new_ca, NewCAPage)
    new_ca.name.setText("Lab Intermediate")
    dialogs.factor_answers = [FactorAnswer(custodians={"bob": TEAM[1][1], "carol": TEAM[2][1]})]
    dialogs.passphrases = [PASSPHRASE]

    new_ca.submit()
    settle(window, qtbot)

    assert len(dialogs.factor_asks) == 1 and dialogs.asked and not dialogs.errors
    assert window.controller.workspace.record("lab-intermediate").role == CertRole.INTERMEDIATE


def test_key_file_and_authenticator_round_trip(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _vault_page(window, dialogs, qtbot)
    key_path = tmp_path / "usb" / "vault.oysterkey"
    key_path.parent.mkdir()
    dialogs.paths = [key_path]
    _settings(window).security.buttons["key_file"].click()
    settle(window, qtbot)
    dialogs.totp_codes = [lambda secret: totp_code(secret, time.time())]
    _settings(window).security.buttons["totp"].click()
    settle(window, qtbot)
    assert key_path.is_file() and len(dialogs.recovery_codes[0]) == 8
    assert _settings(window).security.states["totp"].text() == "Required"
    window.lock()

    answer = FactorAnswer(VAULT_PASSPHRASE, key_file=key_path, code=dialogs.recovery_codes[0][0])
    dialogs.factor_answers = [answer]
    page.buttons["unlock"].click()
    settle(window, qtbot)

    assert page.unlocked and not dialogs.errors


def test_missing_key_file_path_is_reported_and_asked_again(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _vault_page(window, dialogs, qtbot)
    dialogs.paths = [tmp_path / "vault.oysterkey"]
    _settings(window).security.buttons["key_file"].click()
    settle(window, qtbot)
    window.lock()
    dialogs.factor_answers = [
        FactorAnswer(VAULT_PASSPHRASE, key_file=tmp_path / "missing.oysterkey"),
        FactorAnswer(VAULT_PASSPHRASE, key_file=tmp_path / "vault.oysterkey"),
    ]

    page.buttons["unlock"].click()
    settle(window, qtbot)

    assert "No key file" in dialogs.factor_asks[1][1] and page.unlocked


def test_dashboard_posture_reflects_vault(
    window: MainWindow, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _vault_page(window, dialogs, qtbot)
    _split(window, page, dialogs, qtbot)
    window.show_page(Page.DASHBOARD)
    dashboard = window.pages[Page.DASHBOARD]
    assert isinstance(dashboard, DashboardPage)

    assert dashboard.posture["roots"].text() == "1 sealed"
    assert dashboard.posture["unlock"].text() == "2 of 3"
    assert dashboard.posture["totp"].text() == "Off"


def test_guide_search_and_shortcut(window: MainWindow) -> None:
    window.open_guide()
    guide = window.pages[Page.GUIDE]
    assert isinstance(guide, GuidePage) and guide.isVisible()

    guide.search.setText("custodian threshold")

    assert guide.current == "split"
    assert "Shamir" in guide.reader.toPlainText()
    guide.search.setText("zzzz-not-in-the-guide")
    assert guide.empty.isVisibleTo(guide)
