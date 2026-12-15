from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel
from pytestqt.qtbot import QtBot

from oyster_pki.domain.constants import CertRole
from oyster_pki.features.export.bundles import server_bundle
from oyster_pki.features.leaf.service import LeafRequest, execute_leaf, plan_leaf
from oyster_pki.gui.constants import Page
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.pages.analyse import AnalysePage
from tests.conftest import StaticProvider, make_ws
from tests.e2e.gui_support import FakeDialogs, dialogs, open_window, settle
from tests.integration.test_analyse import LOOPBACK, tls_server

__all__ = ["dialogs"]
HOST = "api.acme.lan"


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    ws = make_ws(tmp_path / "store")
    provider = StaticProvider()
    plan = plan_leaf(ws, LeafRequest(CertRole.SERVER, [HOST], {}))
    folder = server_bundle(ws, execute_leaf(ws, plan, provider).record.slug, provider).folder
    ws.close()
    return folder


@pytest.fixture
def window(
    tmp_path: Path, bundle: Path, dialogs: FakeDialogs, qtbot: QtBot
) -> Iterator[MainWindow]:
    yield from open_window(tmp_path / "store", dialogs, qtbot)


def _page(window: MainWindow) -> AnalysePage:
    window.show_page(Page.ANALYSE)
    page = window.pages[Page.ANALYSE]
    assert isinstance(page, AnalysePage)
    return page


def test_remote_chain_details_and_findings(
    window: MainWindow, bundle: Path, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _page(window)
    assert "1 workspace" in page.trust.text()
    page.buttons["remote"].click()
    assert dialogs.errors[-1].startswith("Enter a host")

    with tls_server(bundle / "fullchain.pem", bundle / "key.pem") as port:
        page.address.setText(f"{LOOPBACK}:{port}")
        page.sni.setText(HOST)
        page.system.setChecked(False)
        page.buttons["remote"].click()
        settle(window, qtbot)

    assert page.report is not None and page.report.trusted
    assert len(page.chain.cards) == len(page.report.nodes) >= 2
    assert page.pane.title.text() == page.report.nodes[0].info.common_name
    qtbot.mouseClick(page.chain.cards[-1], Qt.MouseButton.LeftButton)
    assert page.chain.current == len(page.chain.cards) - 1
    assert page.pane.field("CA").startswith("yes")
    assert page.pane.extensions.rowCount() > 0
    assert "BEGIN CERTIFICATE" in page.pane.pem.toPlainText()

    target = tmp_path / "saved.pem"
    dialogs.paths = [target]
    page.pane.save_button.click()
    assert target.read_text(encoding="ascii") == page.report.nodes[-1].info.pem
    page.pane.copy_button.click()

    page.chain.select(0)
    leaf_finding = next(
        i for i in range(page.findings.count()) if "trusted" not in page.findings.item(i).text()
    )
    page._finding_picked(page.findings.item(leaf_finding))
    assert page.verdict.text()


def test_local_file_and_bad_file(
    window: MainWindow, bundle: Path, dialogs: FakeDialogs, qtbot: QtBot, tmp_path: Path
) -> None:
    page = _page(window)
    dialogs.paths = [bundle / "fullchain.pem"]
    page.host.setText(HOST)
    page.buttons["file"].click()
    settle(window, qtbot)
    assert page.report is not None and page.report.source == "fullchain.pem"
    assert page.report.trusted

    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"nothing useful")
    dialogs.paths = [junk]
    page.buttons["file"].click()
    settle(window, qtbot)
    assert dialogs.errors

    dialogs.paths = []
    page.buttons["file"].click()


def test_security_panel_grade_and_options(
    window: MainWindow, bundle: Path, dialogs: FakeDialogs, qtbot: QtBot
) -> None:
    page = _page(window)
    assert not page.security.isVisibleTo(page)
    assert page.http.isChecked() and not page.deep.isChecked() and not page.revocation.isChecked()

    with tls_server(bundle / "fullchain.pem", bundle / "key.pem") as port:
        page.address.setText(f"{LOOPBACK}:{port}")
        page.sni.setText(HOST)
        page.system.setChecked(False)
        page.deep.setChecked(True)
        page.buttons["remote"].click()
        settle(window, qtbot)

    assert page.report is not None and page.report.grade is not None
    assert page.security.isVisibleTo(page)
    assert page.security.badge.text() == page.report.grade.letter
    assert page.security.badge.property("grade") == "success"
    sections = [page.security.body.itemAt(i).widget() for i in range(page.security.body.count())]
    assert len(sections) == 4  # protocols, cipher suite, weak groups, facts
    texts = [w.text() for s in sections for w in s.findChildren(QLabel)]
    assert any(t.startswith("TLS 1.3") for t in texts)
    assert "KEY EXCHANGE" in texts and "Not checked · tick Check revocation" in texts

    dialogs.paths = [bundle / "fullchain.pem"]
    page.buttons["file"].click()
    settle(window, qtbot)
    assert not page.security.isVisibleTo(page)
