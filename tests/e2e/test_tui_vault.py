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


async def test_records_search_journal_and_named_vaults(root: Path) -> None:
    from textual.widgets import Button, Select

    from oyster_pki.tui.modals import MessageModal
    from oyster_pki.tui.record_modals import NewVaultModal, RecordFormModal, RecordModal

    app = _app(root)
    app.controller.create_vault(VAULT_PASSPHRASE)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("v")
        await pilot.pause()
        await pilot.press("u")
        await pilot.pause()
        await pilot.press("a")
        await pilot.pause()
        form = app.screen
        assert isinstance(form, RecordFormModal)
        form.query_one("#name", Input).value = "Web/shop"
        form.query_one("#username", Input).value = "alice"
        form.query_one("#otp", Input).value = "not base32 !"
        await pilot.click("#generate")
        await pilot.click("#save")
        await pilot.pause()
        assert "OTP" in str(form.query_one("#problem", Static).render())
        form.query_one("#otp", Input).value = "JBSWY3DPEHPK3PXP"
        form.query_one("#save", Button).press()
        await pilot.pause()
        assert len(app.controller.record("Web/shop").password) == 24

        screen = app.screen
        screen.query_one("#search", Input).value = "alice"
        await pilot.pause()
        table = screen.query_one("#entries", DataTable)
        assert table.row_count == 1
        table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, RecordModal)
        await pilot.press("r")
        await pilot.click("#copy_code")
        await pilot.click("#edit")
        await pilot.pause()
        assert isinstance(app.screen, RecordFormModal)
        await pilot.press("escape")
        await pilot.press("j")
        await pilot.pause()
        assert isinstance(app.screen, MessageModal)
        await pilot.press("escape")

        await pilot.press("n")
        await pilot.pause()
        assert isinstance(app.screen, NewVaultModal)
        app.screen.query_one("#vault_name", Input).value = "team"
        for widget_id in ("#vault_pass1", "#vault_pass2"):
            app.screen.query_one(widget_id, Input).value = "team vault passphrase"
        await pilot.click("#create")
        await pilot.pause()
        assert app.controller.vaults() == ["default", "team"]
        select = app.screen.query_one("#vault_select", Select)
        select.value = "default"
        await pilot.pause()
        assert app.controller.vault_name == "default"
        assert app.controller.workspace.record(ROOT).key_protection == KeyProtection.VAULT
        assert VaultEntryKind.RECORD.value == "record"


async def test_backup_and_restore_from_the_vault_screen(root: Path, tmp_path: Path) -> None:
    from oyster_pki.tui.path_modal import FieldsModal

    app = _app(root)
    app.controller.create_vault(VAULT_PASSPHRASE)
    archive = tmp_path / "vault.tar"
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("v")
        await pilot.pause()
        await pilot.press("b")
        await pilot.pause()
        assert isinstance(app.screen, FieldsModal)
        app.screen.query_one("#dest", Input).value = str(archive)
        await pilot.click("#ok")
        await pilot.pause()
        assert archive.is_file()
        await pilot.press("r")
        await pilot.pause()
        app.screen.query_one("#source", Input).value = str(archive)
        app.screen.query_one("#name", Input).value = "copy"
        await pilot.click("#ok")
        await pilot.pause()
    assert app.controller.vaults() == ["default", "copy"]
