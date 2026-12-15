from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QIcon, QResizeEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from oyster_pki import brand
from oyster_pki.gui.constants import (
    APP_NAME,
    BRAND_MARK_SIZE,
    ICON_FILE,
    NAV_GROUPS,
    PAGE_ICONS,
    SIDEBAR_WIDTH,
    Page,
)
from oyster_pki.gui.icons import ICON_SIZE, icon, icon_size
from oyster_pki.gui.theme import SPACE_L, SPACE_M, SPACE_S, SPACE_XL, SPACE_XS, active_tokens
from oyster_pki.gui.widgets import button, chip, label


def _brand() -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(SPACE_L, 0, SPACE_L, SPACE_L)
    layout.setSpacing(SPACE_M)
    mark = QLabel()
    mark.setPixmap(QIcon(str(ICON_FILE)).pixmap(BRAND_MARK_SIZE, BRAND_MARK_SIZE))
    mark.setAccessibleName(f"{APP_NAME} logo")
    layout.addWidget(mark)
    names = QVBoxLayout()
    names.setSpacing(0)
    names.addWidget(label(APP_NAME, "brand", selectable=False))
    names.addWidget(label(brand.SHORT_TAGLINE, "caption", selectable=False))
    layout.addLayout(names, 1)
    return row


def workspace_name(path: str) -> str:
    return Path(path).name or path


class ElidedLabel(QLabel):
    def __init__(self, role: str) -> None:
        super().__init__()
        self.full_text = ""
        self.setProperty("role", role)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def set_full_text(self, text: str) -> None:
        self.full_text = text
        self._elide()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._elide()

    def _elide(self) -> None:
        shown = self.fontMetrics().elidedText(
            self.full_text, Qt.TextElideMode.ElideMiddle, self.width()
        )
        self.setText(shown)


class Sidebar(QFrame):
    def __init__(self, on_page: Callable[[Page], None], on_lock: Callable[[], None]) -> None:
        super().__init__()
        self.setProperty("role", "sidebar")
        self.setFixedWidth(SIDEBAR_WIDTH)
        self.buttons: dict[Page, QPushButton] = {}
        self._path = ""
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.session_state = chip("Locked", "muted")
        self.workspace = ElidedLabel("caption")
        self.folder_button = self._folder_button()
        self.lock_button = button("Lock", "ghost", "Forget every passphrase now (Ctrl+L)")
        self.lock_button.setIcon(icon("lock", active_tokens().muted))
        self.lock_button.clicked.connect(on_lock)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, SPACE_XL, 0, SPACE_L)
        layout.setSpacing(SPACE_XS)
        layout.addWidget(_brand())
        layout.addWidget(self._navigation(on_page), 1)
        layout.addWidget(self._session())

    def _navigation(self, on_page: Callable[[Page], None]) -> QScrollArea:
        """The page list scrolls in short windows so the session box always stays whole."""
        body = QWidget()
        column = QVBoxLayout(body)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE_XS)
        for caption, pages in NAV_GROUPS:
            column.addWidget(label(caption, "section", selectable=False))
            for page in pages:
                column.addWidget(self._nav_button(page, on_page))
        column.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(body)
        return scroll

    def _nav_button(self, page: Page, on_page: Callable[[Page], None]) -> QWidget:
        tokens = active_tokens()
        item = button(page.value)
        item.setProperty("role", "nav")
        item.setCheckable(True)
        item.setIcon(icon(PAGE_ICONS[page], tokens.muted, tokens.accent))
        item.setIconSize(icon_size())
        item.setCursor(Qt.CursorShape.PointingHandCursor)
        item.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        item.clicked.connect(lambda: on_page(page))
        self.group.addButton(item)
        self.buttons[page] = item
        holder = QWidget()
        row = QHBoxLayout(holder)
        row.setContentsMargins(SPACE_S + SPACE_XS, 0, SPACE_S + SPACE_XS, 0)
        row.addWidget(item)
        return holder

    def _session(self) -> QWidget:
        frame = QFrame()
        frame.setProperty("role", "session")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(SPACE_M, SPACE_M, SPACE_M, SPACE_M)
        layout.setSpacing(SPACE_S)
        top = QHBoxLayout()
        top.addWidget(label("Session", "caption", selectable=False))
        top.addStretch(1)
        top.addWidget(self.session_state)
        layout.addLayout(top)
        place = QHBoxLayout()
        place.setSpacing(SPACE_S)
        place.addWidget(self.workspace, 1)
        place.addWidget(self.folder_button)
        layout.addLayout(place)
        layout.addWidget(self.lock_button)
        holder = QWidget()
        row = QHBoxLayout(holder)
        row.setContentsMargins(SPACE_M, 0, SPACE_M, 0)
        row.addWidget(frame)
        return holder

    def _folder_button(self) -> QToolButton:
        item = QToolButton()
        item.setIcon(icon("folder-open", active_tokens().muted))
        item.setIconSize(QSize(ICON_SIZE, ICON_SIZE))
        item.setToolTip("Show the workspace folder in the file manager")
        item.setAccessibleName("Show workspace folder")
        item.setCursor(Qt.CursorShape.PointingHandCursor)
        item.setEnabled(False)
        item.clicked.connect(self.open_workspace)
        return item

    def open_workspace(self) -> None:
        if self._path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(self._path))))

    def select(self, page: Page) -> None:
        self.buttons[page].setChecked(True)

    def set_session(self, unlocked: int, workspace: str) -> None:
        text, kind = (f"{unlocked} unlocked", "warning") if unlocked else ("Locked", "success")
        self.session_state.setText(text)
        self.session_state.setProperty("chip", kind)
        self.session_state.style().polish(self.session_state)
        self.lock_button.setEnabled(bool(unlocked))
        self._path = workspace
        self.workspace.set_full_text(workspace_name(workspace))
        self.workspace.setToolTip(workspace)
        self.workspace.setAccessibleName(f"Workspace {workspace}")
        self.folder_button.setEnabled(bool(workspace))
