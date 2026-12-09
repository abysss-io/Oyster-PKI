from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtGui import QGuiApplication

from oyster_pki.gui.constants import CLIPBOARD_CLEAR_MS


def copy_text(text: str) -> None:
    QGuiApplication.clipboard().setText(text)


def copy_secret(text: str) -> None:
    """Copy to the clipboard and clear it again later, unless something else was copied."""
    clipboard = QGuiApplication.clipboard()
    clipboard.setText(text)

    def clear() -> None:
        if clipboard.text() == text:
            clipboard.clear()

    QTimer.singleShot(CLIPBOARD_CLEAR_MS, clear)
