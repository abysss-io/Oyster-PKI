from __future__ import annotations

from pathlib import Path

from oyster_pki.gui.tokens import (
    RADIUS,
    SPACE_L,
    SPACE_M,
    SPACE_S,
    SPACE_XL,
    SPACE_XS,
    Tokens,
    alpha,
)

ASSETS = Path(__file__).with_name("assets")
CONTROL_HEIGHT = 20
HOVER_TINT = 0.10


def asset(name: str) -> str:
    return (ASSETS / name).as_posix()


def buttons(t: Tokens) -> str:
    return f"""
QPushButton, QToolButton {{ background: {t.surface_alt}; color: {t.text};
  border: 1px solid {t.border}; border-radius: {RADIUS}px;
  padding: {SPACE_S}px {SPACE_L}px; min-height: {CONTROL_HEIGHT}px; }}
QPushButton:hover, QToolButton:hover {{ border-color: {t.accent};
  background: {alpha(t.accent, HOVER_TINT)}; }}
QPushButton:pressed, QToolButton:pressed {{ background: {t.selection}; }}
QPushButton:focus, QToolButton:focus {{ border: 2px solid {t.focus}; }}
QPushButton:disabled, QToolButton:disabled {{ color: {t.muted}; background: transparent;
  border-color: {t.surface_alt}; }}
"""


def variants(t: Tokens) -> str:
    return f"""
QPushButton[variant="primary"] {{ background: {t.accent}; color: {t.on_accent};
  border-color: {t.accent}; font-weight: 600; }}
QPushButton[variant="primary"]:hover {{ background: {t.accent_hover}; }}
QPushButton[variant="primary"]:pressed {{ background: {t.accent_pressed}; }}
QPushButton[variant="primary"]:disabled {{ background: {t.surface_alt}; color: {t.muted};
  border-color: {t.surface_alt}; }}
QPushButton[variant="danger"] {{ color: {t.danger}; border-color: {alpha(t.danger, 0.6)}; }}
QPushButton[variant="danger"]:hover {{ background: {alpha(t.danger, HOVER_TINT)};
  border-color: {t.danger}; }}
QPushButton[variant="ghost"] {{ background: transparent; border-color: transparent; }}
QPushButton[variant="ghost"]:hover {{ background: {alpha(t.accent, HOVER_TINT)}; }}
QPushButton[variant]:focus {{ border: 2px solid {t.focus}; }}
QPushButton[variant="danger"]:disabled, QPushButton[variant="ghost"]:disabled {{
  color: {t.muted}; background: transparent; border-color: {t.surface_alt}; }}
QPushButton[hasMenu="true"] {{ padding-left: {SPACE_M}px;
  padding-right: {SPACE_XL + SPACE_XS}px; }}
QPushButton::menu-indicator {{ image: url({asset("chevron.svg")}); width: {SPACE_M}px;
  height: {SPACE_M}px; subcontrol-origin: padding; subcontrol-position: right center;
  right: {SPACE_M}px; }}
QLineEdit QToolButton {{ background: transparent; border: none; padding: 0; min-height: 0; }}
QToolButton[role="icon"] {{ background: transparent; border: 1px solid transparent;
  padding: {SPACE_XS}px; min-width: {CONTROL_HEIGHT}px; }}
QToolButton[role="icon"]:hover {{ border-color: {t.accent};
  background: {alpha(t.accent, HOVER_TINT)}; }}
QToolButton[role="icon"]:pressed {{ background: {t.selection}; }}
QToolButton[role="icon"]:focus {{ border: 1px solid {t.focus}; }}
QToolButton[role="help"] {{ border-radius: {SPACE_M}px; padding: 0; min-width: {SPACE_XL}px;
  min-height: {SPACE_XL}px; max-width: {SPACE_XL}px; max-height: {SPACE_XL}px;
  color: {t.muted}; font-weight: 700; background: transparent; border: 1px solid {t.border}; }}
QToolButton[role="help"]:hover {{ color: {t.accent}; border-color: {t.accent};
  background: {alpha(t.accent, HOVER_TINT)}; }}
QToolButton[role="help"]:pressed {{ background: {t.selection}; color: {t.accent_hover}; }}
QToolButton[role="help"]:focus {{ border: 2px solid {t.focus}; color: {t.text}; }}
QToolButton[role="help"]:disabled {{ color: {t.muted}; border-color: {t.surface_alt}; }}
"""


def tabs(t: Tokens) -> str:
    return f"""
QTabWidget::pane {{ border: none; border-top: 1px solid {t.border}; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; color: {t.muted}; border: none;
  border-bottom: 2px solid transparent; padding: {SPACE_S}px {SPACE_S}px;
  margin-right: {SPACE_XS}px; font-weight: 600; }}
QTabBar::tab:hover {{ color: {t.text}; }}
QTabBar::tab:selected {{ color: {t.accent}; border-bottom-color: {t.accent}; }}
QTabBar::tab:focus {{ color: {t.text}; border-bottom-color: {t.focus}; }}
QTabBar::tab:disabled {{ color: {t.border}; }}
"""
