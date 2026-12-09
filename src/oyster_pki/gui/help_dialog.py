from __future__ import annotations

import re
from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.facade.help import HelpTopic, topics
from oyster_pki.gui.icons import pixmap
from oyster_pki.gui.theme import SPACE_L, SPACE_M, SPACE_S, SPACE_XL, Tokens, active_tokens
from oyster_pki.gui.tokens import FONT_BODY, MONO_FAMILIES

HELP_WIDTH = 640
TABLE_PADDING = 4
HELP_MAX_HEIGHT = 440
HELP_ICON_SIZE = 28
TEXT_MARGIN = SPACE_L
SCROLLBAR_ALLOWANCE = SPACE_XL
LINE_HEIGHT_PERCENT = 140
_ROW = re.compile(r"^ {2,}\S.*\S {2,}\S|^ {2,}\S+ *$")
_ITEM = re.compile(r"^(\d+\.|[-•]) ")


def _paragraph(lines: list[str]) -> str:
    out = ""
    for line in lines:
        text = escape(line.strip())
        if not out:
            out = text
        else:
            out += f"<br>{text}" if _ITEM.match(line) else f" {text}"
    return f"<p>{out}</p>"


def _rest(row: list[str]) -> str:
    return f"<td>{escape(row[1])}</td>" if len(row) > 1 else ""


def _table(rows: list[str]) -> str:
    cells = (re.split(r" {2,}", row.strip(), maxsplit=1) for row in rows)
    body = "".join(f"<tr><td><code>{escape(row[0])}</code></td>{_rest(row)}</tr>" for row in cells)
    return f'<table cellpadding="{TABLE_PADDING}" cellspacing="0">{body}</table>'


def _flush(blocks: list[str], rows: list[str], prose: list[str]) -> None:
    if rows:
        blocks.append(_table(rows))
    if prose:
        blocks.append(_paragraph(prose))
    rows.clear()
    prose.clear()


def detail_html(text: str) -> str:
    blocks: list[str] = []
    rows: list[str] = []
    prose: list[str] = []
    for line in text.splitlines():
        is_row = bool(_ROW.match(line))
        if not line.strip() or (is_row and prose) or (not is_row and rows):
            _flush(blocks, rows, prose)
        if is_row:
            rows.append(line)
        elif line.strip():
            prose.append(line)
    _flush(blocks, rows, prose)
    return "".join(blocks)


def help_css(t: Tokens) -> str:
    mono = ", ".join(f"'{family}'" for family in MONO_FAMILIES)
    return f"""
p {{ color: {t.text}; font-size: {FONT_BODY}px; margin-top: 0; margin-bottom: {SPACE_M}px;
  line-height: {LINE_HEIGHT_PERCENT}%; }}
td {{ color: {t.text}; font-size: {FONT_BODY}px; vertical-align: top; }}
code {{ color: {t.accent}; font-family: {mono}; }}
"""


class HelpDialog(QDialog):
    def __init__(self, parent: QWidget | None, topic: str) -> None:
        super().__init__(parent)
        item = topics()[topic]
        tokens = active_tokens()
        self.setWindowTitle(item.title)
        self.setMinimumWidth(HELP_WIDTH)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(SPACE_XL, SPACE_XL, SPACE_XL, SPACE_L)
        layout.setSpacing(SPACE_L)
        layout.addWidget(self._title(item, tokens))
        layout.addWidget(self._brief(item))
        if item.detail:
            layout.addWidget(self._detail(item, tokens), 1)
        layout.addWidget(self._buttons())

    def _title(self, item: HelpTopic, tokens: Tokens) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_M)
        mark = QLabel()
        mark.setPixmap(pixmap("help", tokens.accent, HELP_ICON_SIZE))
        mark.setFixedSize(HELP_ICON_SIZE, HELP_ICON_SIZE)
        title = QLabel(item.title)
        title.setProperty("role", "title")
        title.setWordWrap(True)
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(mark)
        layout.addWidget(title, 1)
        return row

    def _brief(self, item: HelpTopic) -> QLabel:
        brief = QLabel(item.brief)
        brief.setProperty("role", "lead")
        brief.setWordWrap(True)
        brief.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return brief

    def _detail(self, item: HelpTopic, tokens: Tokens) -> QTextBrowser:
        browser = QTextBrowser()
        browser.setProperty("role", "helptext")
        browser.setOpenExternalLinks(False)
        document = browser.document()
        document.setDefaultStyleSheet(help_css(tokens))
        document.setDocumentMargin(TEXT_MARGIN)
        browser.setHtml(detail_html(item.detail))
        document.setTextWidth(HELP_WIDTH - 2 * SPACE_XL - SCROLLBAR_ALLOWANCE)
        browser.setMinimumHeight(min(int(document.size().height()) + SPACE_S, HELP_MAX_HEIGHT))
        return browser

    def _buttons(self) -> QDialogButtonBox:
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        close.setProperty("variant", "primary")
        close.setDefault(True)
        buttons.rejected.connect(self.reject)
        return buttons
