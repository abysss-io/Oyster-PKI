from __future__ import annotations

from pathlib import Path

import pytest
from textual.widgets import DataTable, Input, Select, Static, Tree

from oyster_pki.tui.app import OysterApp
from oyster_pki.tui.issue_screen import IssueScreen
from oyster_pki.tui.modals import MessageModal, PassphraseModal, RevokeModal
from oyster_pki.tui.screens import BrowseScreen, ExpiryScreen, HomeScreen, InitScreen
from tests.conftest import PASSPHRASE, make_ws

SIZE = (120, 45)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    make_ws(tmp_path / "ws").close()
    return tmp_path / "ws"


async def _unlock(app: OysterApp, pilot: object, secret: str) -> None:
    assert isinstance(app.screen, PassphraseModal)
    app.screen.query_one("#secret", Input).value = secret
    await pilot.press("enter")  # type: ignore[attr-defined]
    await pilot.pause()  # type: ignore[attr-defined]


async def test_init_flow(tmp_path: Path) -> None:
    app = OysterApp(tmp_path / "fresh")
    async with app.run_test(size=SIZE) as pilot:
        assert isinstance(app.screen, InitScreen)
        for widget, value in (
            ("org", "Acme"),
            ("country", "DE"),
            ("pass1", PASSPHRASE),
            ("pass2", PASSPHRASE),
        ):
            app.screen.query_one(f"#{widget}", Input).value = value
        app.screen.query_one("#profile", Select).value = "both"
        await pilot.click("#create")
        await pilot.pause()

        assert isinstance(app.screen, HomeScreen)
        assert len(app.controller.records()) == 8


async def test_init_rejects_mismatch(tmp_path: Path) -> None:
    app = OysterApp(tmp_path / "fresh")
    async with app.run_test(size=SIZE) as pilot:
        app.screen.query_one("#org", Input).value = "Acme"
        app.screen.query_one("#pass1", Input).value = PASSPHRASE
        app.screen.query_one("#pass2", Input).value = "different"
        await pilot.click("#create")
        await pilot.pause()

        assert isinstance(app.screen, InitScreen)


async def test_issue_client_with_passphrase_retry(root: Path) -> None:
    app = OysterApp(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.click("#client")
        await pilot.pause()
        assert isinstance(app.screen, IssueScreen)
        app.screen.query_one("#names", Input).value = "zoe@acme.lan"
        app.screen.query_one("#key", Select).value = "ml-dsa-65"
        await pilot.click("#preview")
        await pilot.pause()
        summary = str(app.screen.query_one("#summary", Static).render())
        assert "ml-dsa-65" in summary and "built into the algorithm" in summary

        await pilot.click("#issue")
        await pilot.pause()
        await _unlock(app, pilot, "wrong passphrase!")
        assert isinstance(app.screen, PassphraseModal) and app.screen._retry
        await _unlock(app, pilot, PASSPHRASE)

        assert isinstance(app.screen, MessageModal)
        assert app.screen._secret and len(app.screen._secret) == 24


async def test_issue_validation_error_stays_on_form(root: Path) -> None:
    app = OysterApp(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("s")
        app.screen.query_one("#names", Input).value = "bad_name"
        await pilot.click("#preview")
        await pilot.pause()

        assert isinstance(app.screen, IssueScreen)


async def test_browse_renew_verify_revoke(root: Path) -> None:
    app = OysterApp(root)
    app.controller.open()
    app.controller.passphrases.remember("acme-root-ca", PASSPHRASE.encode())
    app.controller.passphrases.remember("acme-intermediate-ca", PASSPHRASE.encode())
    async with app.run_test(size=SIZE) as pilot:
        await pilot.click("#browse")
        await pilot.pause()
        assert isinstance(app.screen, BrowseScreen)
        tree = app.screen.query_one("#tree", Tree)
        node = tree.root.children[0].children[0]
        tree.select_node(node)
        await pilot.pause()
        assert app.screen.selected == "acme-intermediate-ca"

        await pilot.press("v")
        await pilot.press("r")
        await pilot.pause()
        await pilot.press("x")
        await pilot.pause()
        assert isinstance(app.screen, RevokeModal)
        app.screen.query_one("#reason", Select).value = "key-compromise"
        await pilot.click("#yes")
        await pilot.pause()

        assert app.controller.workspace.record("acme-intermediate-ca").status.value == "revoked"
        revoked = app.controller.workspace.db.revocations_for("acme-root-ca")
        assert [r.reason for r in revoked] == ["key-compromise"]


async def test_expiry_screen(root: Path) -> None:
    app = OysterApp(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("e")
        await pilot.pause()
        assert isinstance(app.screen, ExpiryScreen)
        app.screen.query_one("#window", Select).value = 365
        await pilot.pause()

        assert app.screen.query_one("#table", DataTable).row_count == 0
