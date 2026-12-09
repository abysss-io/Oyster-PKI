from __future__ import annotations

import argparse
import ctypes
import io
import sys
from collections.abc import Sequence
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from oyster_pki import __version__
from oyster_pki.features.inventory.workspace import default_store_path
from oyster_pki.gui.constants import APP_ID, APP_NAME, ICON_FILE
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.theme import apply_theme


def application(argv: Sequence[str] = ()) -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    if sys.platform == "win32":
        # Groups the taskbar button under our icon instead of python.exe's.
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    app = QApplication(list(argv) or [APP_NAME])
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setDesktopFileName(APP_ID)
    app.setWindowIcon(QIcon(str(ICON_FILE)))
    apply_theme(app)
    return app


def run_gui(root: Path | None = None, argv: Sequence[str] = ()) -> int:
    app = application(argv)
    window = MainWindow(root or default_store_path())
    window.show()
    return app.exec()


def _parse(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="oyster-gui", description=f"{APP_NAME} desktop app")
    parser.add_argument("--store", type=Path, help="workspace directory (env OYSTER_STORE)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args(argv)


def main() -> None:
    # Windowed builds (PyInstaller --windowed) start without console streams.
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, io.StringIO())
    args = _parse(sys.argv[1:])
    sys.exit(run_gui(args.store.expanduser() if args.store else None, sys.argv[:1]))
