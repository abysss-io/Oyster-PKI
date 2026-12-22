from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMenu, QPushButton

from oyster_pki.gui.widgets import button


@dataclass(frozen=True)
class MenuItem:
    key: str
    text: str
    tip: str
    on_trigger: Callable[[], None]
    new_group: bool = False


def menu_button(text: str, items: tuple[MenuItem, ...]) -> tuple[QPushButton, dict[str, QAction]]:
    item = button(text)
    item.setProperty("hasMenu", "true")
    menu = QMenu(item)
    menu.setToolTipsVisible(True)
    actions: dict[str, QAction] = {}
    for spec in items:
        if spec.new_group:
            menu.addSeparator()
        action = QAction(spec.text, menu)
        action.setToolTip(spec.tip)
        # QAction.triggered passes a checked flag that the handlers do not take.
        action.triggered.connect(lambda _=False, run=spec.on_trigger: run())
        menu.addAction(action)
        actions[spec.key] = action
    item.setMenu(menu)
    return item, actions
