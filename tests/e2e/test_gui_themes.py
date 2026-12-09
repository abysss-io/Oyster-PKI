from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtWidgets import QApplication, QDialog, QToolButton
from pytestqt.qtbot import QtBot

from oyster_pki import brand
from oyster_pki.facade.help import topics
from oyster_pki.gui.constants import Page
from oyster_pki.gui.help_dialog import HelpDialog, detail_html
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.appearance import AppearanceSection
from oyster_pki.gui.theme import LIGHT, active_tokens, apply_theme, available_themes, saved_theme
from oyster_pki.gui.widgets import help_button
from tests.conftest import make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window

__all__ = ["dialogs"]


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store").close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


@pytest.fixture(autouse=True)
def restore_light(qtbot: QtBot) -> Iterator[None]:
    yield
    app = QApplication.instance()
    if isinstance(app, QApplication):
        apply_theme(app, LIGHT)


def test_first_run_uses_light_theme(window: MainWindow) -> None:
    assert saved_theme() is LIGHT
    assert window.theme_actions["Light"].isChecked()


def test_change_theme_rebuilds_and_keeps_page(window: MainWindow) -> None:
    window.show_page(Page.CERTIFICATES)

    window.change_theme("Dracula")

    assert active_tokens().name == "Dracula" and saved_theme().name == "Dracula"
    assert window.current_page() is Page.CERTIFICATES
    assert window.theme_actions["Dracula"].isChecked()
    assert QApplication.instance().property("oysterTheme") == "Dracula"  # type: ignore[union-attr]


def test_view_menu_lists_every_theme(window: MainWindow) -> None:
    assert list(window.theme_actions) == available_themes()
    window.theme_actions["Nord"].trigger()

    assert active_tokens().name == "Nord"


def test_appearance_section_switches_theme(window: MainWindow) -> None:
    section = AppearanceSection(window)

    section.options["Solarized Light"].setChecked(True)

    assert active_tokens().name == "Solarized Light"


def test_about_names_abysss_contact_and_repository(
    window: MainWindow, dialogs: FakeDialogs
) -> None:
    window.about()

    about = dialogs.infos[0]
    assert all(item in about for item in (brand.PUBLISHER_URL, brand.CONTACT_EMAIL, brand.REPO_URL))
    assert "github.com/abysss-io" in about


def test_help_button_routes_through_dialogs(dialogs: FakeDialogs, qtbot: QtBot) -> None:
    button = help_button("home", dialogs)
    qtbot.addWidget(button)

    button.click()

    assert isinstance(button, QToolButton) and dialogs.helped == ["home"]


def test_help_dialog_renders_every_topic(qtbot: QtBot) -> None:
    for key in topics():
        dialog = HelpDialog(None, key)
        qtbot.addWidget(dialog)
        assert isinstance(dialog, QDialog) and dialog.windowTitle() == topics()[key].title


def test_detail_html_groups_prose_and_rows() -> None:
    html = detail_html("Intro line\nsecond line.\n\n  a.pem    the a file\n  b.pem    the b file")

    assert "<p>Intro line second line.</p>" in html
    assert html.count("<tr>") == 2 and "<code>a.pem</code>" in html
