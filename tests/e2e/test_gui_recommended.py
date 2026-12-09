from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from pytestqt.qtbot import QtBot

from oyster_pki.domain.constants import CertRole
from oyster_pki.gui.constants import Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.issue import IssuePage
from oyster_pki.gui.pages.new_ca import NewCAPage
from oyster_pki.gui.recommended import RECOMMENDED_SUFFIX
from tests.conftest import make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window

__all__ = ["dialogs"]


@pytest.fixture
def window(tmp_path: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    make_ws(tmp_path / "store", permitted_domains=("acme.lan",)).close()
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _recommended(box: object) -> list[str]:
    texts = [box.itemText(i) for i in range(box.count())]  # type: ignore[attr-defined]
    return [t.removesuffix(RECOMMENDED_SUFFIX) for t in texts if t.endswith(RECOMMENDED_SUFFIX)]


def test_issue_form_marks_the_recommended_choices_per_kind(window: MainWindow) -> None:
    window.start_issue(CertRole.SERVER)
    page = window.pages[Page.ISSUE]
    assert isinstance(page, IssuePage)

    assert [t.split()[0] for t in _recommended(page.key)] == ["ec-p256"]
    assert [t.split()[0] for t in _recommended(page.hash)] == ["sha256"]
    assert page.days.specialValueText() == "(recommended: 397)"
    assert [t.split()[0] for t in _recommended(page.p12)] == ["modern"]

    window.start_issue(CertRole.CLIENT)

    assert page.days.specialValueText() == "(recommended: 365)"


def test_new_ca_form_marks_p384_for_a_root(window: MainWindow) -> None:
    window.start_new_ca(None)
    page = window.pages[Page.NEW_CA]
    assert isinstance(page, NewCAPage)
    page.kind.setCurrentIndex(page.kind.findData(CertRole.ROOT.value))

    assert [t.split()[0] for t in _recommended(page.key)] == ["ec-p384"]
    assert [t.split()[0] for t in _recommended(page.hash)] == ["sha384"]
    assert page.days.specialValueText() == "(recommended: 7300)"
