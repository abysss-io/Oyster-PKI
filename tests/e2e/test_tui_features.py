from __future__ import annotations

from pathlib import Path

import pytest
from textual.widgets import Button, DataTable, Input, Select, Static, Tree

from oyster_pki.domain.constants import CertRole, KeyAlgo
from oyster_pki.tui import widgets
from oyster_pki.tui.app import OysterApp
from oyster_pki.tui.ca_screen import CAScreen
from oyster_pki.tui.issue_screen import IssueScreen
from oyster_pki.tui.modals import MessageModal
from oyster_pki.tui.screens import BrowseScreen, HomeScreen, InitScreen
from oyster_pki.tui.widgets import HelpButton, HelpModal, SecretBox, topics
from tests.conftest import PASSPHRASE, make_ws

SIZE = (140, 50)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    make_ws(tmp_path / "ws").close()
    return tmp_path / "ws"


@pytest.fixture
def copied(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    monkeypatch.setattr(widgets, "copy_text", lambda _app, text: calls.append(text) or "test")
    return calls


def _unlocked(root: Path) -> OysterApp:
    app = OysterApp(root)
    app.controller.open()
    for slug in ("acme-root-ca", "acme-intermediate-ca", "acme-server-ca", "acme-client-ca"):
        app.controller.passphrases.remember(slug, PASSPHRASE.encode())
    return app


async def test_every_screen_has_help_buttons_with_known_topics(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        for opener in ("server", "client", "new_ca"):
            await pilot.press({"server": "s", "client": "c", "new_ca": "a"}[opener])
            await pilot.pause()
            buttons = list(app.screen.query(HelpButton))
            assert len(buttons) >= 6
            assert all(b.topic in topics() and b.tooltip for b in buttons)
            await pilot.press("escape")
            await pilot.pause()


async def test_help_button_and_f1_open_explanations(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("s")
        await pilot.pause()
        app.screen.query_one("Collapsible").collapsed = False
        await pilot.pause()
        key_help = next(b for b in app.screen.query(HelpButton) if b.topic == "key")
        key_help.press()
        await pilot.pause()

        assert isinstance(app.screen, HelpModal)
        table = app.screen.query_one(DataTable)
        assert table.row_count == len(KeyAlgo)
        await pilot.press("escape")
        await pilot.press("f1")
        await pilot.pause()
        assert isinstance(app.screen, HelpModal) and app.screen.topic == "new_server"


async def test_rated_key_options_mark_quantum_safe(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("c")
        await pilot.pause()
        options = app.screen.query_one("#key", Select)._options
        labels = {str(value): str(label) for label, value in options}

        assert "●" in labels["ec-p256"] and "Compat" in labels["ec-p256"]
        assert "Quantum-safe" in labels["ml-dsa-65"]
        assert "Quantum-safe" not in labels["ec-p384"]


async def test_generated_bundle_password_can_be_copied(root: Path, copied: list[str]) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("c")
        await pilot.pause()
        app.screen.query_one("#names", Input).value = "copy@acme.lan"
        await pilot.click("#issue")
        await pilot.pause()
        assert isinstance(app.screen, MessageModal)
        await pilot.click(".copy")
        await pilot.pause()

        assert copied and len(copied[0]) == 24
        assert app.screen.query_one(SecretBox).display


async def test_chosen_bundle_password_is_not_redisplayed(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("c")
        await pilot.pause()
        app.screen.query_one("#names", Input).value = "own@acme.lan"
        app.screen.query_one("#password", Input).value = "my own long password"
        await pilot.click("#issue")
        await pilot.pause()

        assert isinstance(app.screen, MessageModal) and app.screen._secret is None


async def test_short_bundle_password_rejected_before_issuing(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("c")
        await pilot.pause()
        app.screen.query_one("#names", Input).value = "short@acme.lan"
        app.screen.query_one("#password", Input).value = "short"
        await pilot.click("#issue")
        await pilot.pause()

        assert isinstance(app.screen, IssueScreen)
        assert not any(r.slug == "short-acme-lan" for r in app.controller.records())


async def test_init_generate_passphrase_fills_and_copies(tmp_path: Path, copied: list[str]) -> None:
    app = OysterApp(tmp_path / "fresh")
    async with app.run_test(size=SIZE) as pilot:
        assert isinstance(app.screen, InitScreen)
        app.screen.query_one("#org", Input).value = "Gen"
        await pilot.click("#generate")
        await pilot.pause()
        first = app.screen.query_one("#pass1", Input).value
        assert first == app.screen.query_one("#pass2", Input).value and len(first) == 24
        app.screen.query_one("#generated .copy", Button).press()
        await pilot.pause()
        app.screen.query_one("#create", Button).press()
        await pilot.pause()

        assert copied == [first]
        assert isinstance(app.screen, HomeScreen)


async def test_add_second_hierarchy(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("a")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CAScreen)
        assert not screen.query_one("#parent-group").display
        screen.query_one("#name", Input).value = "Lab"
        screen.query_one("#generate", Button).press()
        await pilot.pause()
        await pilot.press("ctrl+s")
        await pilot.pause()

        assert isinstance(app.screen, MessageModal)
        slugs = {r.slug for r in app.controller.records()}
        assert {"lab-root-ca", "lab-intermediate-ca", "lab-server-ca", "lab-client-ca"} <= slugs
        labels = [label for label, _ in app.controller.issuer_choices(CertRole.SERVER)]
        assert any("acme-server-ca ● default" in label for label in labels)
        assert any(
            "lab-server-ca  (lab-intermediate-ca ← lab-root-ca)" in label for label in labels
        )


async def test_add_intermediate_and_issuing_ca_reusing_parent_passphrase(root: Path) -> None:
    app = _unlocked(root)
    controller = app.controller
    assert [s for _, s in controller.parent_choices("intermediate")] == ["acme-root-ca"]
    assert {s for _, s in controller.parent_choices("issuing-server")} == {
        "acme-root-ca",
        "acme-intermediate-ca",
    }
    async with app.run_test(size=SIZE) as pilot:
        app.open_ca("acme-root-ca")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CAScreen)
        assert screen.query_one("#parent", Select).value == "acme-root-ca"
        screen.query_one("#name", Input).value = "Second Intermediate"
        await pilot.press("ctrl+s")
        await pilot.pause()

        record = controller.workspace.record("second-intermediate")
        assert record.parent_slug == "acme-root-ca" and record.role == CertRole.INTERMEDIATE
        assert "second-intermediate" in {s for _, s in controller.parent_choices("issuing-client")}


async def test_new_root_requires_passphrase(root: Path) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("a")
        await pilot.pause()
        app.screen.query_one("#kind", Select).value = "root"
        await pilot.pause()
        app.screen.query_one("#name", Input).value = "Solo Root"
        await pilot.press("ctrl+s")
        await pilot.pause()

        assert isinstance(app.screen, CAScreen)
        assert "solo-root" not in {r.slug for r in app.controller.records()}


async def test_browse_export_default_and_home_stats(root: Path, copied: list[str]) -> None:
    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        stats = str(app.screen.query_one("#stats", Static).render())
        assert "4 CAs" in stats
        await pilot.press("b")
        await pilot.pause()
        assert isinstance(app.screen, BrowseScreen)
        tree = app.screen.query_one("#tree", Tree)
        server_ca = tree.root.children[0].children[0].children[0]
        tree.move_cursor(server_ca)
        await pilot.pause()
        detail = str(app.screen.query_one("#detail", Static).render())
        assert "● default issuer" in detail and "Strength" in detail
        await pilot.press("p")
        await pilot.pause()

        assert isinstance(app.screen, MessageModal)
        assert app.controller.workspace.store.export_dir("acme-server-ca").is_dir()


async def test_browse_note_modal_saves_marks_and_clears(root: Path) -> None:
    from textual.widgets import TextArea

    from oyster_pki.tui.modals import NoteModal

    app = _unlocked(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("b")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, BrowseScreen)
        await pilot.press("n")
        await pilot.pause()
        assert not isinstance(app.screen, NoteModal)  # nothing selected yet

        screen.show_detail("acme-root-ca")
        await pilot.press("n")
        await pilot.pause()
        assert isinstance(app.screen, NoteModal)
        app.screen.query_one("#note", TextArea).text = "[red]offline[/] in the safe"
        await pilot.click("#save")
        await pilot.pause()

        assert app.screen is screen
        labels = [str(n.label) for n in screen.query_one(Tree).root.children]
        assert any("✎" in label for label in labels)
        assert "[red]offline[/] in the safe" in str(screen.query_one("#detail", Static).render())

        await pilot.press("n")
        await pilot.pause()
        app.screen.query_one("#note", TextArea).text = ""
        await pilot.click("#save")
        await pilot.pause()
        assert app.controller.note("acme-root-ca") == ""
        await pilot.press("n")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is screen


async def test_notifications_never_parse_markup(tmp_path: Path) -> None:
    from unittest.mock import patch

    from textual.app import App

    app = OysterApp(tmp_path / "ws")
    with patch.object(App, "notify") as base:
        app.notify("[b]CN=evil[/b]", severity="error")
    assert base.call_args.kwargs["markup"] is False
    assert base.call_args.args[0] == "[b]CN=evil[/b]"
