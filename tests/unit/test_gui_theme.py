from __future__ import annotations

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from PySide6.QtWidgets import QApplication

from oyster_pki.domain.errors import InputError
from oyster_pki.gui.runner import error_text
from oyster_pki.gui.text import size_text
from oyster_pki.gui.theme import (
    DARK,
    LIGHT,
    THEMES,
    Tokens,
    active_tokens,
    available_themes,
    palette,
    saved_theme,
    set_theme,
    stylesheet,
)

AA_TEXT = 4.5
AA_LARGE = 3.0
_LINEAR_THRESHOLD = 0.04045


def _luminance(color: str) -> float:
    channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [
        c / 12.92 if c <= _LINEAR_THRESHOLD else ((c + 0.055) / 1.055) ** 2.4 for c in channels
    ]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(first: str, second: str) -> float:
    high, low = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("tokens", list(THEMES.values()), ids=list(THEMES))
def test_tokens_meet_wcag_aa(tokens: Tokens) -> None:
    for background in (tokens.bg, tokens.surface, tokens.surface_alt, tokens.raised):
        assert contrast(tokens.text, background) >= AA_TEXT
        assert contrast(tokens.muted, background) >= AA_TEXT
    assert contrast(tokens.on_accent, tokens.accent) >= AA_TEXT
    assert contrast(tokens.accent, tokens.bg) >= AA_LARGE
    assert contrast(tokens.text, tokens.selection) >= AA_TEXT
    for semantic in (tokens.danger, tokens.warning, tokens.success, tokens.accent):
        assert contrast(semantic, tokens.surface) >= AA_TEXT


@pytest.mark.parametrize("tokens", list(THEMES.values()), ids=list(THEMES))
def test_stylesheet_and_palette_use_tokens(tokens: Tokens) -> None:
    sheet = stylesheet(tokens)

    assert tokens.accent in sheet and "check-" in sheet
    for state in (":hover", ":focus", ":pressed", ":disabled"):
        assert state in sheet
    assert palette(tokens).window().color().name().upper() == tokens.bg


def test_size_and_error_text() -> None:
    assert [size_text(n) for n in (0, 1023, 2048, 5 * 1024 * 1024)] == [
        "0 B",
        "1023 B",
        "2.0 KiB",
        "5.0 MiB",
    ]
    assert error_text(InputError("bad")) == "bad"
    assert error_text(KeyError("x")).startswith("Unexpected error: KeyError")


def test_default_theme_is_light_and_registry_lists_all() -> None:
    assert saved_theme() is LIGHT
    assert available_themes()[:2] == ["Light", "Dark"]
    assert len(available_themes()) >= 5


def test_set_theme_persists_and_activates(qapp: QApplication) -> None:
    chosen = set_theme(qapp, "Nord")

    assert chosen.name == "Nord" and saved_theme() is chosen and active_tokens() is chosen
    assert set_theme(qapp, "nonsense") is LIGHT
    assert saved_theme() is LIGHT and DARK is not LIGHT
