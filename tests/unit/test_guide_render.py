from __future__ import annotations

import pytest

from oyster_pki.facade.guide import GuideSection, plain_callouts, sections

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from PySide6.QtCore import QUrl
from PySide6.QtGui import QImage, QTextDocument
from PySide6.QtWidgets import QApplication

from oyster_pki.gui.guide_images import ILLUSTRATIONS
from oyster_pki.gui.guide_render import (
    mix,
    parse_blocks,
    register,
    section_html,
)
from oyster_pki.gui.icons import ICONS
from oyster_pki.gui.tokens import DARK, LIGHT

BODY = """Intro paragraph.

1. First step
   continues here.
2. Second step

> [!WARNING] Careful with this.
> It is serious.

Closing paragraph."""


@pytest.fixture(scope="module")
def qt_app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _section(body: str = BODY, illustration: str = "chain") -> GuideSection:
    return GuideSection("x", "Group", "Title", "Summary", body, "shield", illustration)


def test_parse_blocks_splits_markdown_steps_and_callouts() -> None:
    blocks = parse_blocks(BODY)

    assert [b.kind for b in blocks] == ["markdown", "steps", "warning", "markdown"]
    assert blocks[1].items == ("First step continues here.", "Second step")
    assert blocks[2].text == "Careful with this. It is serious."


def test_plain_callouts_keep_the_tui_readable() -> None:
    assert plain_callouts("> [!TIP] Do this.") == "> **Tip:** Do this."
    assert plain_callouts("> a normal quote") == "> a normal quote"


def test_optional_fields_default_to_empty() -> None:
    bare = GuideSection("a", "g", "t", "s", "b")

    assert (bare.icon, bare.illustration) == ("", "")


def test_every_declared_icon_and_illustration_ships() -> None:
    for item in sections():
        assert not item.icon or (ICONS / f"{item.icon}.svg").is_file(), item.id
        assert not item.illustration or (ILLUSTRATIONS / f"{item.illustration}.svg").is_file()


def test_section_html_has_hero_steps_and_callout(qt_app: QApplication) -> None:
    html = section_html(_section(), LIGHT)

    assert "guide:illustration" in html and "guide:step-2" in html
    assert "guide:callout-warning" in html and "Warning" in html


def test_section_without_illustration_has_no_picture(qt_app: QApplication) -> None:
    assert "guide:illustration" not in section_html(_section(illustration=""), DARK)


def test_register_adds_tinted_images(qt_app: QApplication) -> None:
    document = QTextDocument()

    register(document, _section(), LIGHT)

    for name in ("illustration", "step-1", "callout-tip"):
        image = document.resource(QTextDocument.ResourceType.ImageResource, QUrl(f"guide:{name}"))
        assert isinstance(image, QImage) and not image.isNull()


def test_mix_blends_colours() -> None:
    assert mix("#000000", "#ffffff", 0.5) == "#808080"
    assert mix("#102030", "#ffffff", 1.0) == "#102030"
