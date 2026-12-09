from __future__ import annotations

import os
import shutil
import subprocess

from textual.app import App

_TIMEOUT_SECONDS = 3
_TERMINAL = "terminal (OSC 52)"
_TOOLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("WAYLAND_DISPLAY", ("wl-copy",)),
    ("DISPLAY", ("xclip", "-selection", "clipboard")),
    ("DISPLAY", ("xsel", "--clipboard", "--input")),
    ("SYSTEMROOT", ("clip",)),
)


def copy_text(app: App[object], text: str) -> str:
    """Copy via a desktop clipboard tool when present, and always via OSC 52 for SSH/tmux."""
    app.copy_to_clipboard(text)
    return _system_copy(text) or _TERMINAL


def _system_copy(text: str) -> str | None:
    for env, argv in _TOOLS:
        executable = shutil.which(argv[0])
        if not os.environ.get(env) or executable is None:
            continue
        try:
            # The secret goes through stdin, never argv, so it is not visible in `ps`.
            subprocess.run(  # noqa: S603
                [executable, *argv[1:]],
                input=text.encode(),
                check=True,
                timeout=_TIMEOUT_SECONDS,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        return argv[0]
    return None
