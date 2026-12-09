from __future__ import annotations

from PySide6.QtCore import QSettings
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

from oyster_pki.gui.constants import APP_ID, APP_NAME
from oyster_pki.gui.styles import stylesheet
from oyster_pki.gui.tokens import (
    DARK,
    DEFAULT_THEME,
    FONT_BODY,
    FONT_CAPTION,
    LIGHT,
    MONO_FAMILIES,
    SPACE_L,
    SPACE_M,
    SPACE_S,
    SPACE_XL,
    SPACE_XS,
    SPACE_XXL,
    THEMES,
    Tokens,
)

THEME_PROPERTY = "oysterTheme"
THEME_KEY = "appearance/theme"
__all__ = [
    "DARK",
    "LIGHT",
    "SPACE_L",
    "SPACE_M",
    "SPACE_S",
    "SPACE_XL",
    "SPACE_XS",
    "SPACE_XXL",
    "THEMES",
    "Tokens",
    "apply_theme",
    "available_themes",
    "palette",
    "saved_theme",
    "set_theme",
    "stylesheet",
]


def _settings() -> QSettings:
    return QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, APP_ID, APP_NAME)


def available_themes() -> list[str]:
    return list(THEMES)


def saved_theme() -> Tokens:
    return THEMES.get(str(_settings().value(THEME_KEY, DEFAULT_THEME)), LIGHT)


def set_theme(app: QApplication, name: str) -> Tokens:
    chosen = THEMES.get(name, LIGHT)
    _settings().setValue(THEME_KEY, chosen.name)
    return apply_theme(app, chosen)


def apply_theme(app: QApplication, tokens: Tokens | None = None) -> Tokens:
    chosen = tokens or saved_theme()
    app.setStyle("Fusion")
    app.setPalette(palette(chosen))
    font = QFont(app.font())
    font.setPixelSize(FONT_BODY)
    app.setFont(font)
    app.setStyleSheet(stylesheet(chosen))
    app.setProperty(THEME_PROPERTY, chosen.name)
    return chosen


def _palette_colors(t: Tokens) -> dict[QPalette.ColorRole, str]:
    role = QPalette.ColorRole
    return {
        role.Window: t.bg,
        role.WindowText: t.text,
        role.Base: t.surface,
        role.AlternateBase: t.surface_alt,
        role.Text: t.text,
        role.Button: t.surface_alt,
        role.ButtonText: t.text,
        role.Highlight: t.accent,
        role.HighlightedText: t.on_accent,
        role.ToolTipBase: t.surface_alt,
        role.ToolTipText: t.text,
        role.PlaceholderText: t.muted,
        role.Link: t.accent,
        role.BrightText: t.danger,
    }


def palette(t: Tokens) -> QPalette:
    role = QPalette.ColorRole
    result = QPalette()
    for item, color in _palette_colors(t).items():
        result.setColor(item, QColor(color))
    for item in (role.Text, role.ButtonText, role.WindowText):
        result.setColor(QPalette.ColorGroup.Disabled, item, QColor(t.muted))
    return result


def mono_font() -> QFont:
    font = QFont()
    font.setFamilies(MONO_FAMILIES)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setPixelSize(FONT_CAPTION + 1)
    return font


def active_tokens() -> Tokens:
    app = QApplication.instance()
    name = app.property(THEME_PROPERTY) if isinstance(app, QApplication) else None
    return THEMES.get(str(name), LIGHT)
