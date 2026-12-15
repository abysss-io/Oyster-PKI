from __future__ import annotations

from pathlib import Path

import pytest
from textual.widgets import Checkbox, Input, Static, Tree

from oyster_pki.domain.constants import CertRole
from oyster_pki.features.export.bundles import server_bundle
from oyster_pki.features.leaf.service import LeafRequest, execute_leaf, plan_leaf
from oyster_pki.tui.analyse_screen import AnalyseScreen
from oyster_pki.tui.app import OysterApp
from tests.conftest import StaticProvider, make_ws
from tests.integration.test_analyse import LOOPBACK, tls_server

SIZE = (160, 50)
HOST = "api.acme.lan"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path / "store"


@pytest.fixture
def bundle(root: Path) -> Path:
    ws = make_ws(root)
    provider = StaticProvider()
    plan = plan_leaf(ws, LeafRequest(CertRole.SERVER, [HOST], {}))
    folder = server_bundle(ws, execute_leaf(ws, plan, provider).record.slug, provider).folder
    ws.close()
    return folder


async def _wait_for(pilot: object, screen: AnalyseScreen, text: str) -> str:
    for _ in range(100):
        await pilot.pause(0.05)  # type: ignore[attr-defined]
        shown = str(screen.query_one("#summary", Static).render())
        if text in shown:
            return shown
    raise AssertionError(f"{text!r} never shown")


async def test_remote_and_file_analysis(root: Path, bundle: Path) -> None:
    app = OysterApp(root)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("n")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, AnalyseScreen)
        with tls_server(bundle / "fullchain.pem", bundle / "key.pem") as port:
            screen.query_one("#address", Input).value = f"{LOOPBACK}:{port}"
            screen.query_one("#sni", Input).value = HOST
            screen.query_one("#deep", Checkbox).value = True
            await pilot.click("#remote")
            summary = await _wait_for(pilot, screen, "Findings")
        assert "LEAF" in summary and "Oyster workspace" in summary
        assert "Grade A" in summary and "Weak group" in summary and "Key exchange" in summary
        tree = screen.query_one("#chain", Tree)
        node, labels = tree.root, []
        while node.children:
            node = node.children[0]
            labels.append(str(node.label))
        assert "LEAF" in labels[0] and "ROOT" in labels[-1] and len(labels) >= 2
        tree.focus()
        await pilot.press("down", "down")
        await pilot.pause()
        assert "SHA-256" in str(screen.query_one("#detail", Static).render())

        screen.query_one("#path", Input).value = str(bundle / "nope.pem")
        await pilot.click("#file")
        await pilot.pause(0.3)
        screen.query_one("#path", Input).value = str(bundle / "fullchain.pem")
        screen.query_one("#host", Input).focus()
        await pilot.press("enter")
        await _wait_for(pilot, screen, "fullchain.pem")
