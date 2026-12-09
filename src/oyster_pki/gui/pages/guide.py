from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QFont, QResizeEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.facade.guide import section, sections
from oyster_pki.gui.guide_render import document_css, icon_exists, register, section_html
from oyster_pki.gui.icons import icon, icon_size
from oyster_pki.gui.theme import SPACE_L, SPACE_M, SPACE_XL, Tokens, active_tokens
from oyster_pki.gui.widgets import BasePage, Shell, card, header, label, page_layout

SECTION_ROLE = Qt.ItemDataRole.UserRole
ICON_ROLE = Qt.ItemDataRole.UserRole + 1
TOC_WIDTH = 280
READER_MARGIN = SPACE_XL
READER_MAX_WIDTH = 820
TOC_ROW_HEIGHT = 36


class Reader(QTextBrowser):
    """Keeps the text column at a readable width and centred in wide windows."""

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        spare = (self.viewport().width() - READER_MAX_WIDTH) // 2
        margin = float(max(READER_MARGIN, spare))
        if self.document().documentMargin() != margin:
            self.document().setDocumentMargin(margin)


class GuidePage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search the guide…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.filter)
        self.toc = _make_toc()
        self.toc.currentItemChanged.connect(self._chosen)
        self.reader = Reader()
        self.reader.setOpenExternalLinks(False)
        self.reader.document().setDocumentMargin(READER_MARGIN)
        self.empty = label("Nothing in the guide matches that search.", "muted")
        self.empty.setVisible(False)
        self.current: str | None = None
        self._build()
        self._fill()
        self.refresh()

    def _build(self) -> None:
        layout = page_layout(self)
        subtitle = "How each part of Oyster works and the PKI and security concepts behind it."
        layout.addWidget(header("Guide", subtitle, "home", self.shell.dialogs))
        left = QWidget()
        column = QVBoxLayout(left)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE_M)
        column.addWidget(self.search)
        column.addWidget(self.toc, 1)
        column.addWidget(self.empty)
        left.setFixedWidth(TOC_WIDTH)
        body = QHBoxLayout()
        body.setSpacing(SPACE_L)
        body.addWidget(left)
        body.addWidget(card(self.reader, grow=self.reader), 1)
        layout.addLayout(body, 1)

    def _fill(self) -> None:
        group = ""
        for item in sections():
            if item.group != group:
                group = item.group
                self.toc.addItem(_group_item(group))
            entry = QListWidgetItem(item.title)
            entry.setSizeHint(QSize(0, TOC_ROW_HEIGHT))
            entry.setData(SECTION_ROLE, item.id)
            entry.setToolTip(item.summary)
            if icon_exists(item.icon):
                entry.setData(ICON_ROLE, item.icon)
            self.toc.addItem(entry)
        self.open_section(sections()[0].id)

    def open_section(self, section_id: str) -> None:
        for row in range(self.toc.count()):
            entry = self.toc.item(row)
            if entry is not None and entry.data(SECTION_ROLE) == section_id:
                self.toc.setCurrentItem(entry)
                return

    def _chosen(self, entry: QListWidgetItem | None) -> None:
        section_id = entry.data(SECTION_ROLE) if entry is not None else None
        if not section_id:
            return
        self.current = str(section_id)
        self._render(active_tokens())

    def _render(self, tokens: Tokens) -> None:
        if self.current is None:
            return
        item = section(self.current)
        document = self.reader.document()
        document.setDefaultStyleSheet(document_css(tokens))
        register(document, item, tokens)
        self.reader.setHtml(section_html(item, tokens))
        register(document, item, tokens)

    def filter(self, text: str) -> None:
        shown = {item.id for item in sections() if item.matches(text)}
        groups = {item.group for item in sections() if item.id in shown}
        for row in range(self.toc.count()):
            entry = self.toc.item(row)
            if entry is None:
                continue
            section_id = entry.data(SECTION_ROLE)
            hidden = section_id not in shown if section_id else entry.text() not in groups
            entry.setHidden(hidden)
        self.empty.setVisible(not shown)
        if shown and self.current not in shown:
            self.open_section(next(item.id for item in sections() if item.id in shown))

    def refresh(self) -> None:
        tokens = active_tokens()
        for row in range(self.toc.count()):
            entry = self.toc.item(row)
            name = entry.data(ICON_ROLE) if entry is not None else None
            if entry is not None and name:
                entry.setIcon(icon(str(name), tokens.muted))
        self._render(tokens)


def _make_toc() -> QListWidget:
    toc = QListWidget()
    toc.setProperty("role", "toc")
    toc.setWordWrap(True)
    toc.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    toc.setIconSize(icon_size())
    return toc


def _group_item(text: str) -> QListWidgetItem:
    entry = QListWidgetItem(text.upper())
    entry.setFlags(Qt.ItemFlag.NoItemFlags)
    font = QFont()
    font.setBold(True)
    entry.setFont(font)
    return entry
