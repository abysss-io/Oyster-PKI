from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from oyster_pki.gui.theme import SPACE_L, SPACE_S, active_tokens
from oyster_pki.gui.widgets import button, icon_label, label

EMPTY_ICON_SIZE = 40
EMPTY_HINT_WIDTH = 420
COMPACT_HINT_WIDTH = 240
_CENTER = Qt.AlignmentFlag.AlignHCenter


class EmptyState(QWidget):
    """Icon, title and hint with up to two actions; stands in for content that is not there."""

    def __init__(self, icon_name: str, hint_width: int = EMPTY_HINT_WIDTH) -> None:
        super().__init__()
        self.hint_width = hint_width
        self.title = label("", "heading")
        self.hint = label("", "muted")
        self.action = button("", "primary")
        self.secondary = button("")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hint.setFixedWidth(hint_width)
        self._build(icon_name)
        self.show_message("", "")

    def _build(self, icon_name: str) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(SPACE_S)
        layout.setContentsMargins(0, SPACE_L, 0, SPACE_L)
        layout.addStretch(1)
        icon = icon_label(icon_name, active_tokens().muted, EMPTY_ICON_SIZE)
        layout.addWidget(icon, 0, _CENTER)
        layout.addWidget(self.title, 0, _CENTER)
        layout.addWidget(self.hint, 0, _CENTER)
        row = QHBoxLayout()
        row.setSpacing(SPACE_S)
        row.setContentsMargins(0, SPACE_S, 0, 0)
        row.addStretch(1)
        row.addWidget(self.action)
        row.addWidget(self.secondary)
        row.addStretch(1)
        layout.addLayout(row)
        layout.addStretch(1)

    def show_message(self, title: str, hint: str, action: str = "", secondary: str = "") -> None:
        self.title.setText(title)
        self.hint.setText(hint)
        self.hint.setMinimumHeight(max(0, self.hint.heightForWidth(self.hint_width)))
        for item, text in ((self.action, action), (self.secondary, secondary)):
            item.setText(text)
            item.setVisible(bool(text))
