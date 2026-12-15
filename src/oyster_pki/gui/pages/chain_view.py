from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeyEvent, QMouseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.inspect import utc_now
from oyster_pki.facade.analyse_text import validity
from oyster_pki.features.analyse.report import ChainNode
from oyster_pki.gui.icons import pixmap
from oyster_pki.gui.theme import SPACE_M, SPACE_S, SPACE_XS, active_tokens
from oyster_pki.gui.widgets import chip, label

NODE_ICON_SIZE = 20
CARD_MIN_WIDTH = 240
CARD_MAX_WIDTH = 420
EMPTY_HEIGHT = 48
SEVERITY_CHIP = {
    Severity.ERROR: ("Problem", "danger"),
    Severity.WARNING: ("Warning", "warning"),
    Severity.INFO: ("Note", "accent"),
    Severity.OK: ("OK", "success"),
}
ROLE_ICONS = {"leaf": "certificates", "intermediate": "chain", "root": "shield"}


class NodeCard(QFrame):
    """One certificate in the chain: click, Enter or Space shows its details."""

    clicked = Signal()

    def __init__(self, node: ChainNode) -> None:
        super().__init__()
        self.setProperty("role", "chain-node")
        self.setProperty("selected", False)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumWidth(CARD_MIN_WIDTH)
        self.setMaximumWidth(CARD_MAX_WIDTH)
        self.setAccessibleName(f"{node.role} certificate {node.info.common_name}")
        self._fill(node)

    def _fill(self, node: ChainNode) -> None:
        text, kind = SEVERITY_CHIP[node.status]
        title = label(node.info.common_name, "heading", selectable=False)
        glyph = QLabel()
        role_icon = ROLE_ICONS.get(node.role, "certificates")
        glyph.setPixmap(pixmap(role_icon, active_tokens().accent, NODE_ICON_SIZE))
        top = QHBoxLayout()
        top.setSpacing(SPACE_S)
        top.addWidget(glyph)
        top.addWidget(title, 1)
        top.addWidget(chip(text, kind))
        column = QVBoxLayout(self)
        column.setContentsMargins(SPACE_M, SPACE_S, SPACE_M, SPACE_S)
        column.setSpacing(SPACE_XS)
        column.addLayout(top)
        column.addWidget(label(f"{node.role.capitalize()} · {node.origin}", "muted", False))
        column.addWidget(label(validity(node.info, utc_now()), "muted", False))

    def height_for(self, width: int) -> int:
        layout = self.layout()
        return layout.totalHeightForWidth(width) if layout else self.sizeHint().height()

    def set_selected(self, value: bool) -> None:
        self.setProperty("selected", value)
        self.style().unpolish(self)
        self.style().polish(self)

    @property
    def is_selected(self) -> bool:
        return bool(self.property("selected"))

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            return
        super().keyPressEvent(event)


def _arrow() -> QLabel:
    arrow = label("→", "heading", selectable=False)
    arrow.setToolTip("issued by")
    arrow.setAccessibleName("issued by")
    return arrow


class ChainView(QScrollArea):
    """Leaf → intermediates → root as a row of linked cards; the selection drives the details."""

    selected = Signal(int)

    def __init__(self) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.cards: list[NodeCard] = []
        self.set_nodes([])

    def set_nodes(self, nodes: list[ChainNode]) -> None:
        body = QWidget()
        row = QHBoxLayout(body)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACE_S)
        self.cards = []
        for position, node in enumerate(nodes):
            if position:
                row.addWidget(_arrow())
            card = NodeCard(node)
            card.clicked.connect(lambda index=position: self.select(index))
            row.addWidget(card, 1)
            self.cards.append(card)
        if not nodes:
            row.addWidget(label("Analyse a server or open a file to see its chain.", "muted"))
        row.addStretch(0 if nodes else 1)
        self.setWidget(body)
        height = max((c.height_for(CARD_MIN_WIDTH) for c in self.cards), default=EMPTY_HEIGHT)
        self.setFixedHeight(height + self.horizontalScrollBar().sizeHint().height())
        if self.cards:
            self.select(0)

    def select(self, index: int) -> None:
        for position, card in enumerate(self.cards):
            card.set_selected(position == index)
        if 0 <= index < len(self.cards):
            self.ensureWidgetVisible(self.cards[index])
            self.selected.emit(index)

    @property
    def current(self) -> int:
        return next((i for i, card in enumerate(self.cards) if card.is_selected), -1)
