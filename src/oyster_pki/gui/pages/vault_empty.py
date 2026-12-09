from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QVBoxLayout, QWidget

from oyster_pki.gui.theme import SPACE_L, SPACE_S, active_tokens
from oyster_pki.gui.widgets import button, icon_label, label

EMPTY_ICON_SIZE = 40
EMPTY_MIN_HEIGHT = 200
EMPTY_HINT_WIDTH = 420
_CENTER = Qt.AlignmentFlag.AlignHCenter


class EmptyState(QWidget):
    def __init__(self, icon_name: str) -> None:
        super().__init__()
        self.setMinimumHeight(EMPTY_MIN_HEIGHT)
        self.title = label("", "heading")
        self.hint = label("", "muted")
        self.action = button("", "primary")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hint.setFixedWidth(EMPTY_HINT_WIDTH)
        layout = QVBoxLayout(self)
        layout.setSpacing(SPACE_S)
        layout.setContentsMargins(SPACE_L, SPACE_L, SPACE_L, SPACE_L)
        layout.addStretch(1)
        icon = icon_label(icon_name, active_tokens().muted, EMPTY_ICON_SIZE)
        layout.addWidget(icon, 0, _CENTER)
        layout.addWidget(self.title, 0, _CENTER)
        layout.addWidget(self.hint, 0, _CENTER)
        layout.addSpacing(SPACE_S)
        layout.addWidget(self.action, 0, _CENTER)
        layout.addStretch(1)

    def show_message(self, title: str, hint: str, action: str | None) -> None:
        self.title.setText(title)
        self.hint.setText(hint)
        self.hint.setMinimumHeight(self.hint.heightForWidth(EMPTY_HINT_WIDTH))
        self.action.setText(action or "")
        self.action.setVisible(action is not None)
