from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import ValidationError
from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from oyster_pki.domain.constants import MAX_PASSPHRASE_ATTEMPTS, VAULT_SLOT
from oyster_pki.domain.errors import OysterError
from oyster_pki.facade.vault_security import credentials_from
from oyster_pki.features.session.provider import (
    PassphraseNeeded,
    SessionPassphrases,
    VaultFactorsNeeded,
)
from oyster_pki.gui.dialogs import Dialogs

Action = Callable[[], Any]
Done = Callable[[Any], None]


class _Signals(QObject):
    finished = Signal(object)
    failed = Signal(object)


class _Job(QRunnable):
    def __init__(self, action: Action) -> None:
        super().__init__()
        self.action = action
        self.signals = _Signals()

    def run(self) -> None:
        try:
            result = self.action()
        except Exception as exc:  # every failure is reported in the UI thread
            self.signals.failed.emit(exc)
            return
        self.signals.finished.emit(result)


def error_text(exc: BaseException) -> str:
    if isinstance(exc, ValidationError):
        return str(exc.errors()[0]["msg"]).removeprefix("Value error, ")
    if isinstance(exc, OysterError):
        return str(exc)
    return f"Unexpected error: {type(exc).__name__}: {exc}"


class Runner(QObject):
    """Runs one use case at a time off the UI thread and asks for passphrases as needed."""

    busy_changed = Signal(bool)

    def __init__(self, passphrases: SessionPassphrases, dialogs: Dialogs) -> None:
        super().__init__()
        self.passphrases = passphrases
        self.dialogs = dialogs
        self.busy = False
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(1)
        self._pending: tuple[Action, Done] | None = None
        self._job: _Job | None = None
        self._attempts: dict[str, int] = {}

    def run(self, action: Action, on_success: Done) -> bool:
        if self.busy:
            return False
        self._set_busy(True)
        self._pending = (action, on_success)
        self._job = _Job(action)
        self._job.setAutoDelete(False)
        self._job.signals.finished.connect(self._finished)
        self._job.signals.failed.connect(self._failed)
        self._pool.start(self._job)
        return True

    def wait(self) -> None:
        self._pool.waitForDone()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.busy_changed.emit(busy)

    def _take(self) -> tuple[Action, Done]:
        if self._pending is None:
            raise RuntimeError("no pending job")
        pending, self._pending, self._job = self._pending, None, None
        self._set_busy(False)
        return pending

    def _finished(self, result: object) -> None:
        _, on_success = self._take()
        self._attempts.clear()
        on_success(result)

    def _failed(self, exc: object) -> None:
        action, on_success = self._take()
        if isinstance(exc, PassphraseNeeded):
            self._ask(exc, action, on_success)
            return
        if isinstance(exc, VaultFactorsNeeded):
            self._ask_factors(exc, action, on_success)
            return
        self._attempts.clear()
        self.dialogs.error(error_text(exc) if isinstance(exc, BaseException) else str(exc))

    def _ask(self, need: PassphraseNeeded, action: Action, on_success: Done) -> None:
        tries = self._attempts.get(need.slug, 0)
        if tries >= MAX_PASSPHRASE_ATTEMPTS:
            self._attempts.clear()
            self.dialogs.error(f"Wrong passphrase for {need.slug}")
            return
        secret = self.dialogs.ask_passphrase(need.label, tries > 0)
        if not secret:
            self._attempts.clear()
            return
        self._attempts[need.slug] = tries + 1
        self.passphrases.remember(need.slug, secret.encode())
        self.run(action, on_success)

    def _ask_factors(self, need: VaultFactorsNeeded, action: Action, on_success: Done) -> None:
        tries = self._attempts.get(VAULT_SLOT, 0)
        if tries >= MAX_PASSPHRASE_ATTEMPTS:
            self._attempts.clear()
            self.dialogs.error(need.problem or "The vault stayed locked")
            return
        answer = self.dialogs.ask_factors(need.policy, need.problem)
        if answer is None:
            self._attempts.clear()
            return
        self._attempts[VAULT_SLOT] = tries + 1
        try:
            self.passphrases.offer(credentials_from(answer))
        except OysterError as exc:
            self._ask_factors(
                VaultFactorsNeeded(need.policy, str(exc), need.vault), action, on_success
            )
            return
        self.run(action, on_success)
