from __future__ import annotations

from pathlib import Path

from oyster_pki.gui.tokens import (
    FONT_BODY,
    FONT_CAPTION,
    FONT_HEADING,
    FONT_STAT,
    FONT_TITLE,
    RADIUS,
    RADIUS_L,
    SPACE_L,
    SPACE_M,
    SPACE_S,
    SPACE_XL,
    SPACE_XS,
    Tokens,
    alpha,
)

ASSETS = Path(__file__).with_name("assets")
INDICATOR = 16
SCROLLBAR = 10
CONTROL_HEIGHT = 20
CHIP_TINT = 0.16
CHIP_RADIUS = 9  # Qt ignores a radius above half the widget height
HOVER_TINT = 0.10
LUMA_RED, LUMA_GREEN, LUMA_BLUE = 0.299, 0.587, 0.114
LIGHT_LUMA = 150


def stylesheet(t: Tokens) -> str:
    parts = (
        _base,
        _text,
        _containers,
        _buttons,
        _variants,
        _inputs,
        _indicators,
        _views,
        _nav,
        _chips,
        _scrollbars,
    )
    return "".join(part(t) for part in parts)


def _asset(name: str) -> str:
    return (ASSETS / name).as_posix()


def _check_asset(t: Tokens) -> str:
    return "check-dark.svg" if _is_light(t.accent) else "check-light.svg"


def _is_light(color: str) -> bool:
    red, green, blue = (int(color[i : i + 2], 16) for i in (1, 3, 5))
    return red * LUMA_RED + green * LUMA_GREEN + blue * LUMA_BLUE > LIGHT_LUMA


def _semantic(t: Tokens) -> dict[str, str]:
    return {"success": t.success, "warning": t.warning, "danger": t.danger, "accent": t.accent}


def _base(t: Tokens) -> str:
    return f"""
QWidget {{ font-size: {FONT_BODY}px; }}
QToolTip {{ background: {t.raised}; color: {t.text}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; padding: {SPACE_S}px {SPACE_M}px; font-size: {FONT_BODY}px; }}
QStatusBar {{ background: {t.surface}; color: {t.muted}; border-top: 1px solid {t.border}; }}
QStatusBar::item {{ border: none; }}
QMenuBar {{ background: {t.surface}; color: {t.text}; border-bottom: 1px solid {t.border};
  padding: {SPACE_XS}px; }}
QMenuBar::item {{ padding: {SPACE_XS}px {SPACE_M}px; border-radius: {RADIUS}px; }}
QMenu {{ background: {t.raised}; color: {t.text}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; padding: {SPACE_XS}px; }}
QMenu::item {{ padding: {SPACE_S}px {SPACE_XL}px; border-radius: {SPACE_XS}px; }}
QMenu::separator {{ height: 1px; background: {t.border}; margin: {SPACE_XS}px {SPACE_S}px; }}
QMenu::item:selected, QMenuBar::item:selected {{ background: {t.selection}; }}
QSplitter::handle {{ background: transparent; width: {SPACE_S}px; }}
QProgressBar {{ background: {t.surface_alt}; border: none; border-radius: {SPACE_XS}px;
  max-height: {SPACE_XS + 2}px; min-width: {SPACE_XL * 4}px; }}
QProgressBar::chunk {{ background: {t.accent}; border-radius: {SPACE_XS}px; }}
"""


def _text(t: Tokens) -> str:
    return f"""
QLabel {{ background: transparent; }}
QLabel[role="title"] {{ font-size: {FONT_TITLE}px; font-weight: 700; }}
QLabel[role="heading"] {{ font-size: {FONT_HEADING}px; font-weight: 600; }}
QLabel[role="brand"] {{ font-size: {FONT_HEADING + 4}px; font-weight: 800; }}
QLabel[role="caption"] {{ color: {t.muted}; font-size: {FONT_CAPTION}px; }}
QLabel[role="section"] {{ color: {t.muted}; font-size: {FONT_CAPTION - 1}px; font-weight: 700;
  padding: {SPACE_M}px {SPACE_M}px {SPACE_XS}px {SPACE_M}px; }}
QLabel[role="overline"] {{ color: {t.muted}; font-size: {FONT_CAPTION - 1}px; font-weight: 700; }}
QLabel[role="muted"] {{ color: {t.muted}; }}
QLabel[role="lead"] {{ font-size: {FONT_HEADING}px; font-weight: 600; }}
QLabel[role="stat"] {{ font-size: {FONT_STAT}px; font-weight: 700; }}
QLabel[role="danger"] {{ color: {t.danger}; }}
QLabel[role="warning"] {{ color: {t.warning}; }}
QLabel[role="success"] {{ color: {t.success}; }}
QLabel[role="mono"] {{ color: {t.text}; }}
"""


def _containers(t: Tokens) -> str:
    return f"""
QFrame[role="card"] {{ background: {t.surface}; border: 1px solid {t.border};
  border-radius: {RADIUS_L}px; }}
QFrame[role="tile"] {{ background: {t.surface_alt}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; }}
QFrame[role="sidebar"] {{ background: {t.surface}; border-right: 1px solid {t.border}; }}
QFrame[role="session"] {{ background: {t.surface_alt}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; }}
QFrame[role="divider"] {{ background: {t.border}; max-height: 1px; min-height: 1px; border: none; }}
QScrollArea, QScrollArea > QWidget > QWidget {{ background: transparent; border: none; }}
QTextBrowser {{ background: {t.surface}; color: {t.text}; border: none;
  selection-background-color: {t.selection}; }}
QTextBrowser[role="helptext"] {{ background: {t.surface_alt}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; }}
"""


def _buttons(t: Tokens) -> str:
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


def _variants(t: Tokens) -> str:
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
QToolButton[role="help"] {{ border-radius: {SPACE_M}px; padding: 0; min-width: {SPACE_XL}px;
  min-height: {SPACE_XL}px; max-width: {SPACE_XL}px; max-height: {SPACE_XL}px;
  color: {t.muted}; font-weight: 700; background: transparent; border: 1px solid {t.border}; }}
QToolButton[role="help"]:hover {{ color: {t.accent}; border-color: {t.accent};
  background: {alpha(t.accent, HOVER_TINT)}; }}
QToolButton[role="help"]:pressed {{ background: {t.selection}; color: {t.accent_hover}; }}
QToolButton[role="help"]:focus {{ border: 2px solid {t.focus}; color: {t.text}; }}
QToolButton[role="help"]:disabled {{ color: {t.muted}; border-color: {t.surface_alt}; }}
"""


def _inputs(t: Tokens) -> str:
    return f"""
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit {{ background: {t.bg};
  color: {t.text}; border: 1px solid {t.border}; border-radius: {RADIUS}px;
  padding: {SPACE_S - 1}px {SPACE_M}px; selection-background-color: {t.selection};
  selection-color: {t.text}; min-height: {CONTROL_HEIGHT}px; }}
QPlainTextEdit {{ padding: {SPACE_S}px; }}
QLineEdit:hover, QComboBox:hover, QSpinBox:hover {{ border-color: {t.accent}; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{
  border: 2px solid {t.focus}; }}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ color: {t.muted};
  background: {t.surface_alt}; }}
QComboBox QAbstractItemView {{ background: {t.raised}; color: {t.text};
  border: 1px solid {t.border}; selection-background-color: {t.selection};
  selection-color: {t.text}; outline: 0; }}
QComboBox::drop-down {{ border: none; width: {SPACE_XL}px; }}
QComboBox::down-arrow {{ image: url({_asset("chevron.svg")}); width: {SPACE_M}px;
  height: {SPACE_M}px; }}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}
"""


def _indicators(t: Tokens) -> str:
    return f"""
QCheckBox, QRadioButton {{ background: transparent; spacing: {SPACE_S}px; }}
QCheckBox:focus, QRadioButton:focus {{ color: {t.focus}; }}
QCheckBox:disabled, QRadioButton:disabled {{ color: {t.muted}; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: {INDICATOR}px; height: {INDICATOR}px;
  border: 2px solid {t.muted}; background: {t.surface}; }}
QCheckBox::indicator {{ border-radius: {SPACE_XS}px; }}
QRadioButton::indicator {{ border-radius: {INDICATOR // 2 + 2}px; }}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {t.accent}; }}
QCheckBox::indicator:checked {{ background: {t.accent}; border-color: {t.accent};
  image: url({_asset(_check_asset(t))}); }}
QRadioButton::indicator:checked {{ border-color: {t.accent}; background: qradialgradient(
  cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5, stop:0 {t.accent}, stop:0.55 {t.accent},
  stop:0.6 {t.surface}, stop:1 {t.surface}); }}
QCheckBox::indicator:disabled, QRadioButton::indicator:disabled {{
  border-color: {t.surface_alt}; }}
"""


def _views(t: Tokens) -> str:
    return f"""
QTreeWidget, QTableWidget, QListWidget {{ background: {t.surface}; color: {t.text};
  border: 1px solid {t.border}; border-radius: {RADIUS}px;
  alternate-background-color: {t.surface_alt}; outline: 0; }}
QTreeWidget::item, QTableWidget::item {{ padding: {SPACE_S - 2}px {SPACE_XS}px; }}
QTreeWidget::item:hover, QTableWidget::item:hover, QListWidget::item:hover {{
  background: {alpha(t.accent, HOVER_TINT)}; }}
QTreeWidget::item:selected, QTableWidget::item:selected, QListWidget::item:selected {{
  background: {t.selection}; color: {t.text}; }}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{ background: {t.surface_alt}; color: {t.muted}; border: none;
  border-bottom: 1px solid {t.border}; padding: {SPACE_S}px {SPACE_M}px; font-weight: 600;
  font-size: {FONT_CAPTION}px; }}
QListWidget[role="toc"] {{ background: transparent; border: none; }}
QListWidget[role="toc"]::item {{ padding: {SPACE_S}px {SPACE_M}px; border-radius: {RADIUS}px;
  margin: 1px 0; }}
QListWidget[role="toc"]::item:selected {{ background: {t.selection}; color: {t.accent};
  font-weight: 600; }}
"""


def _nav(t: Tokens) -> str:
    return f"""
QPushButton[role="nav"] {{ background: transparent; border: none; text-align: left;
  padding: {SPACE_S + 2}px {SPACE_M}px; border-radius: {RADIUS}px; color: {t.text};
  font-size: {FONT_BODY}px; }}
QPushButton[role="nav"]:hover {{ background: {alpha(t.accent, HOVER_TINT)}; }}
QPushButton[role="nav"]:checked {{ background: {t.selection}; color: {t.accent};
  font-weight: 600; border-left: 3px solid {t.accent}; }}
QPushButton[role="nav"]:focus {{ border: 2px solid {t.focus}; }}
QFrame[role="chain-node"] {{ background: {t.surface_alt}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; }}
QFrame[role="chain-node"]:hover {{ border-color: {t.accent}; }}
QFrame[role="chain-node"][selected="true"] {{ background: {t.selection};
  border: 2px solid {t.accent}; }}
QFrame[role="chain-node"]:focus {{ border: 2px solid {t.focus}; }}
QFrame[role="tile"] {{ background: {t.surface_alt}; border: 1px solid {t.border};
  border-radius: {RADIUS}px; }}
"""


def _chips(t: Tokens) -> str:
    rules = [f"""QLabel[chip="{name}"] {{ color: {color}; background: {alpha(color, CHIP_TINT)};
  border: 1px solid {alpha(color, 0.45)}; border-radius: {CHIP_RADIUS}px;
  padding: 2px {SPACE_S + 2}px; font-size: {FONT_CAPTION}px; font-weight: 600; }}
QLabel[stat="{name}"] {{ color: {color}; }}
QLabel[grade="{name}"] {{ color: {color}; background: {alpha(color, CHIP_TINT)};
  border: 2px solid {color}; border-radius: {RADIUS_L}px; font-size: {FONT_STAT}px;
  font-weight: 800; padding: {SPACE_S}px; }}
""" for name, color in _semantic(t).items()]
    muted = f"""QLabel[chip="muted"] {{ color: {t.muted}; background: {t.surface_alt};
  border: 1px solid {t.border}; border-radius: {CHIP_RADIUS}px; padding: 2px {SPACE_S + 2}px;
  font-size: {FONT_CAPTION}px; font-weight: 600; }}
"""
    return "".join(rules) + muted


def _scrollbars(t: Tokens) -> str:
    return f"""
QScrollBar:vertical {{ background: transparent; width: {SCROLLBAR}px; margin: 2px; }}
QScrollBar:horizontal {{ background: transparent; height: {SCROLLBAR}px; margin: 2px; }}
QScrollBar::handle {{ background: {t.border}; border-radius: {SCROLLBAR // 2 - 1}px;
  min-height: {SPACE_XL}px; min-width: {SPACE_XL}px; }}
QScrollBar::handle:hover {{ background: {t.muted}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
"""
