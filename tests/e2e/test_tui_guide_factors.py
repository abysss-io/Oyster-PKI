from __future__ import annotations

from pathlib import Path

import pytest
from textual.pilot import Pilot
from textual.widgets import Input, ListView, Markdown, Static

from oyster_pki.tui.app import OysterApp
from oyster_pki.tui.factor_modal import FactorModal
from oyster_pki.tui.guide_screen import GuideScreen
from oyster_pki.tui.vault_screen import VaultScreen
from tests.conftest import PASSPHRASE, VAULT_PASSPHRASE, make_ws

SIZE = (140, 50)
ROOT = "acme-root-ca"
SETTLE_ROUNDS = 50
TEAM = [
    ("alice", "alice long passphrase"),
    ("bob", "bob long passphrase!"),
    ("carol", "carol pass 333"),
]


async def _toc_ids(pilot: Pilot[None], toc: ListView, expected: list[str]) -> list[str]:
    for _ in range(SETTLE_ROUNDS):
        ids = [str(item.id) for item in toc.children]
        if ids == expected:
            break
        await pilot.pause(0.05)
    return ids


@pytest.fixture
def app(tmp_path: Path) -> OysterApp:
    make_ws(tmp_path / "ws").close()
    oyster = OysterApp(tmp_path / "ws")
    oyster.controller.open()
    oyster.controller.passphrases.remember(ROOT, PASSPHRASE.encode())
    return oyster


def _split_and_lock(app: OysterApp) -> None:
    app.controller.create_vault(VAULT_PASSPHRASE)
    app.controller.vault_split(TEAM, 2)
    app.controller.passphrases = type(app.controller.passphrases)(None, None)


async def _answer(app: OysterApp, pilot: object, values: dict[str, str]) -> None:
    assert isinstance(app.screen, FactorModal)
    for selector, value in values.items():
        app.screen.query_one(selector, Input).value = value
    await pilot.click("#ok")  # type: ignore[attr-defined]
    await pilot.pause()  # type: ignore[attr-defined]


async def test_split_vault_unlocks_through_factor_modal(app: OysterApp) -> None:
    _split_and_lock(app)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("v")
        await pilot.pause()
        assert "2 of 3" in str(app.screen.query_one("#protection", Static).render())
        await pilot.press("u")
        await pilot.pause()
        await _answer(
            app, pilot, {"#custodian-0": "wrong passphrase!!", "#custodian-1": TEAM[1][1]}
        )
        assert isinstance(app.screen, FactorModal) and "alice" in app.screen.problem
        await _answer(app, pilot, {"#custodian-0": TEAM[0][1], "#custodian-2": TEAM[2][1]})

        assert isinstance(app.screen, VaultScreen)
        assert ROOT in str(app.screen.query_one("#status", Static).render())


async def test_factor_modal_cancel_leaves_vault_locked(app: OysterApp) -> None:
    _split_and_lock(app)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("v", "u")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()

        assert isinstance(app.screen, VaultScreen)
        assert "locked" in str(app.screen.query_one("#status", Static).render())


async def test_guide_screen_search_and_open(app: OysterApp) -> None:
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("g")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, GuideScreen) and screen.current == "welcome"
        screen.query_one("#search", Input).value = "custodian threshold"
        toc = screen.query_one("#toc", ListView)
        assert await _toc_ids(pilot, toc, ["split"]) == ["split"]

        await screen.show("split")

        assert screen.current == "split"
        assert screen.query_one("#reader", Markdown).source.startswith("# ")
