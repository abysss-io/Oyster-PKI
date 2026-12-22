from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QActionGroup, QCloseEvent, QGuiApplication, QIcon, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QMainWindow,
    QMenu,
    QProgressBar,
    QStackedWidget,
    QWidget,
)
from shiboken6 import isValid

from oyster_pki.domain.constants import CertRole
from oyster_pki.facade.controller import Controller
from oyster_pki.gui.constants import (
    APP_NAME,
    ICON_FILE,
    STATUS_MESSAGE_MS,
    WINDOW_MIN_SIZE,
    WINDOW_SIZE,
    Page,
)
from oyster_pki.gui.dialogs import Dialogs
from oyster_pki.gui.pages.analyse import AnalysePage
from oyster_pki.gui.pages.certificates import CertificatesPage
from oyster_pki.gui.pages.dashboard import DashboardPage
from oyster_pki.gui.pages.guide import GuidePage
from oyster_pki.gui.pages.issue import IssuePage
from oyster_pki.gui.pages.new_ca import NewCAPage
from oyster_pki.gui.pages.settings import SettingsPage
from oyster_pki.gui.pages.setup import SetupPage
from oyster_pki.gui.pages.vault import VaultPage
from oyster_pki.gui.runner import Runner
from oyster_pki.gui.sidebar import Sidebar
from oyster_pki.gui.theme import active_tokens, available_themes, set_theme
from oyster_pki.gui.widgets import BasePage

Key = QKeySequence.StandardKey | str | None


class MainWindow(QMainWindow):
    def __init__(self, root: Path, dialogs: Dialogs | None = None) -> None:
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(QIcon(str(ICON_FILE)))
        self._focus: QWidget | None = None
        self.resize(*WINDOW_SIZE)
        self.setMinimumSize(*WINDOW_MIN_SIZE)
        self.dialogs = dialogs or Dialogs(self)
        self.controller = Controller(root)
        self.runner = Runner(self.controller.passphrases, self.dialogs)
        self.runner.busy_changed.connect(self._busy)
        self.progress = self._progress()
        self.theme_actions: dict[str, QAction] = {}
        self._build()
        self._menus()
        self.open_root(root)

    def _progress(self) -> QProgressBar:
        progress = QProgressBar()
        progress.setRange(0, 0)
        progress.setVisible(False)
        self.statusBar().addPermanentWidget(progress)
        return progress

    def _create_pages(self) -> dict[Page, BasePage]:
        return {
            Page.DASHBOARD: DashboardPage(self),
            Page.CERTIFICATES: CertificatesPage(self),
            Page.ISSUE: IssuePage(self),
            Page.NEW_CA: NewCAPage(self),
            Page.ANALYSE: AnalysePage(self),
            Page.VAULT: VaultPage(self),
            Page.GUIDE: GuidePage(self),
            Page.SETTINGS: SettingsPage(self),
        }

    def _build(self) -> None:
        self.setup = SetupPage(self)
        self.stack = QStackedWidget()
        self.root_stack = QStackedWidget()
        self.sidebar = Sidebar(self.show_page, self.lock)
        self.pages = self._create_pages()
        for widget in self.pages.values():
            self.stack.addWidget(widget)
        main = QWidget()
        layout = QHBoxLayout(main)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.sidebar)
        layout.addWidget(self.stack, 1)
        self.root_stack.addWidget(self.setup)
        self.root_stack.addWidget(main)
        self.setCentralWidget(self.root_stack)

    def _menus(self) -> None:
        file_menu = self.menuBar().addMenu("&File")
        self._action(
            file_menu, "&Open workspace…", self.choose_workspace, QKeySequence.StandardKey.Open
        )
        self._action(file_menu, "&Lock (forget passphrases)", self.lock, "Ctrl+L")
        file_menu.addSeparator()
        self._action(file_menu, "&Quit", self.close, QKeySequence.StandardKey.Quit)
        self._theme_menu(self.menuBar().addMenu("&View"))
        go_menu = self.menuBar().addMenu("&Go")
        for number, page in enumerate(Page, start=1):
            self._action(go_menu, page.value, self._goto(page), f"Ctrl+{number}")
        help_menu = self.menuBar().addMenu("&Help")
        self._action(help_menu, "&Guide", self.open_guide, QKeySequence.StandardKey.HelpContents)
        self._action(help_menu, "&About Oyster", self.about, None)

    def _theme_menu(self, view_menu: QMenu) -> None:
        menu = view_menu.addMenu("&Theme")
        group = QActionGroup(self)
        group.setExclusive(True)
        for name in available_themes():
            action = QAction(name, self)
            action.setCheckable(True)
            action.setChecked(name == active_tokens().name)
            action.triggered.connect(self._theme_chooser(name))
            group.addAction(action)
            menu.addAction(action)
            self.theme_actions[name] = action

    def _theme_chooser(self, name: str) -> Callable[[], None]:
        return lambda: self.change_theme(name)

    def change_theme(self, name: str) -> None:
        app = QApplication.instance()
        if not isinstance(app, QApplication):
            return
        tokens = set_theme(app, name)
        self.theme_actions[tokens.name].setChecked(True)
        shown = self.current_page()
        index = self.root_stack.currentIndex()
        self._build()
        self.root_stack.setCurrentIndex(index)
        self.update_session()
        if self.controller.ws is None:
            self.setup.refresh()
        else:
            self.show_page(shown or Page.DASHBOARD)

    def current_page(self) -> Page | None:
        current = self.stack.currentWidget()
        return next((page for page, widget in self.pages.items() if widget is current), None)

    def _action(self, menu: QMenu, text: str, slot: Callable[[], object], shortcut: Key) -> None:
        action = QAction(text, self)
        if shortcut is not None:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(slot)
        menu.addAction(action)

    def _goto(self, page: Page) -> Callable[[], None]:
        return lambda: self.show_page(page)

    def open_guide(self) -> None:
        if self.controller.ws is None:
            self.dialogs.help("home")
            return
        self.show_page(Page.GUIDE)

    def update_session(self) -> None:
        self.sidebar.set_session(self.controller.passphrases.unlocked, str(self.controller.root))

    def open_root(self, root: Path) -> None:
        self.controller.close()
        self.controller = Controller(root)
        self.runner.passphrases = self.controller.passphrases
        self.update_session()
        if self.controller.open():
            self.workspace_ready()
        else:
            self.root_stack.setCurrentWidget(self.setup)
            self.setup.refresh()

    def workspace_ready(self) -> None:
        self.root_stack.setCurrentIndex(1)
        self.show_page(Page.DASHBOARD)
        self.refresh_all()

    def show_page(self, page: Page) -> None:
        if self.controller.ws is None:
            return
        self.sidebar.select(page)
        self.stack.setCurrentWidget(self.pages[page])
        self.pages[page].refresh()
        self.pages[page].setFocus(Qt.FocusReason.OtherFocusReason)

    def refresh_all(self) -> None:
        if self.controller.ws is None:
            return
        for widget in self.pages.values():
            widget.refresh()

    def start_new_ca(self, parent: str | None) -> None:
        self.show_page(Page.NEW_CA)
        new_ca = self.pages[Page.NEW_CA]
        if isinstance(new_ca, NewCAPage):
            new_ca.start(parent)

    def start_issue(self, kind: CertRole) -> None:
        self.show_page(Page.ISSUE)
        issue = self.pages[Page.ISSUE]
        if isinstance(issue, IssuePage):
            issue.set_kind(kind)

    def notify(self, text: str) -> None:
        self.statusBar().showMessage(text, STATUS_MESSAGE_MS)

    def _busy(self, busy: bool) -> None:
        self.progress.setVisible(busy)
        if busy:
            self._focus = QApplication.focusWidget()
        self.update_session()
        self.root_stack.setEnabled(not busy)
        self.menuBar().setEnabled(not busy)
        if busy:
            QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        else:
            QGuiApplication.restoreOverrideCursor()
            self._restore_focus()

    def _restore_focus(self) -> None:
        # Disabling the pages drops keyboard focus; without this, arrow keys stop after one row.
        widget, self._focus = self._focus, None
        if widget is not None and isValid(widget) and widget.isVisible():
            widget.setFocus(Qt.FocusReason.OtherFocusReason)

    def choose_workspace(self) -> None:
        folder = self.dialogs.open_dir("Open or create a workspace")
        if folder is not None:
            self.open_root(folder)

    def lock(self) -> None:
        if self.controller.ws is None:
            return
        self.controller.lock()
        vault = self.pages[Page.VAULT]
        if isinstance(vault, VaultPage):
            vault.lock()
        self.update_session()
        self.notify("Passphrases forgotten; the next signing step asks again")

    def about(self) -> None:
        from oyster_pki import __version__, brand

        credits = f"{brand.BYLINE}\n{brand.REPO_URL}"
        text = f"{APP_NAME} {__version__}\n{brand.TAGLINE}\n\n{brand.SUMMARY}\n\n{credits}"
        self.dialogs.info(f"About {APP_NAME}", text)

    def closeEvent(self, event: QCloseEvent) -> None:
        self.runner.wait()
        self.controller.close()
        event.accept()
