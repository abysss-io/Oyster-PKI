from __future__ import annotations

from pathlib import Path

import pytest
from textual.widgets import DataTable, Input, Static, Tree

from oyster_pki.domain.constants import KeyProtection, VaultEntryKind
from oyster_pki.tui.app import OysterApp
from oyster_pki.tui.modals import PassphraseModal
from oyster_pki.tui.screens import BrowseScreen
from oyster_pki.tui.vault_screen import VaultScreen
from tests.conftest import PASSPHRASE, VAULT_PASSPHRASE, make_ws

SIZE = (140, 50)
ROOT = "acme-root-ca"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    make_ws(tmp_path / "ws").close()
    return tmp_path / "ws"


def _app(root: Path) -> OysterApp:
    app = OysterApp(root)
    app.controller.open()
    app.controller.passphrases.remember(ROOT, PASSPHRASE.encode())
    return app


async def _answer(app: OysterApp, pilot: object, secret: str) -> None:
    assert isinstance(app.screen, PassphraseModal)
    app.screen.query_one("#secret", Input).value = secret
    await pilot.press("enter")  # type: ignore[attr-defined]
    await pilot.pause()  # type: ignore[attr-defined]


async def test_create_vault_then_unlock_and_list(root: Path) -> None:
    app = _app(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("v")
        await pilot.pause()
        assert isinstance(app.screen, VaultScreen)
        app.screen.query_one("#pass1", Input).value = VAULT_PASSPHRASE
        app.screen.query_one("#pass2", Input).value = VAULT_PASSPHRASE
        await pilot.click("#create")
        await pilot.pause()

        assert app.controller.workspace.record(ROOT).key_protection == KeyProtection.VAULT
        app.controller.passphrases = type(app.controller.passphrases)(None, None)
        await pilot.press("u")
        await pilot.pause()
        await _answer(app, pilot, VAULT_PASSPHRASE)
        table = app.screen.query_one("#entries", DataTable)
        assert table.row_count == 1
        assert ROOT in str(app.screen.query_one("#status", Static).render())
        await pilot.press("k")
        await pilot.press("s")
        await pilot.pause()


async def test_browse_toggle_seal(root: Path) -> None:
    app = _app(root)
    app.controller.create_vault(VAULT_PASSPHRASE)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("b")
        await pilot.pause()
        assert isinstance(app.screen, BrowseScreen)
        tree = app.screen.query_one("#tree", Tree)
        tree.select_node(tree.root.children[0])
        await pilot.pause()
        assert app.screen.selected == ROOT

        await pilot.press("l")
        await pilot.pause()
        assert app.controller.workspace.record(ROOT).key_protection == KeyProtection.OWN
        await pilot.press("l")
        await pilot.pause()
        assert app.controller.workspace.record(ROOT).key_protection == KeyProtection.VAULT


async def test_tui_init_creates_vault(tmp_path: Path) -> None:
    app = OysterApp(tmp_path / "fresh")
    async with app.run_test(size=SIZE) as pilot:
        for widget, value in (("org", "Acme"), ("pass1", PASSPHRASE), ("pass2", PASSPHRASE)):
            app.screen.query_one(f"#{widget}", Input).value = value
        await pilot.click("#create")
        await pilot.pause()

        assert app.controller.has_vault()
        view = app.controller.vault_view()
        assert view.sealed == ["acme-root-ca"]
        assert {e.kind for e in view.entries.values()} == {VaultEntryKind.CA_KEY}
