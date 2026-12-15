from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from pytestqt.qtbot import QtBot

from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.domain.records import Record
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.facade.vault_security import FactorAnswer, SplitAnswer
from oyster_pki.features.vault.protection import TotpEnrollment
from oyster_pki.gui.dialogs import Dialogs, Field
from oyster_pki.gui.main_window import MainWindow
from oyster_pki.gui.record_types import RecordTools

WAIT_MS = 30_000


@dataclass
class FakeDialogs(Dialogs):
    """Scripted answers instead of modal dialogs; records what the app showed."""

    passphrases: list[str | None] = field(default_factory=list)
    fields: list[dict[str, str] | None] = field(default_factory=list)
    new_passphrases: list[str | None] = field(default_factory=list)
    choices: list[str | None] = field(default_factory=list)
    confirms: list[bool] = field(default_factory=list)
    paths: list[Path | None] = field(default_factory=list)
    asked: list[tuple[str, bool]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    results: list[tuple[str, str, str | None]] = field(default_factory=list)
    helped: list[str] = field(default_factory=list)
    factor_answers: list[FactorAnswer | None] = field(default_factory=list)
    factor_asks: list[tuple[UnlockPolicy, str]] = field(default_factory=list)
    splits: list[SplitAnswer | None] = field(default_factory=list)
    totp_codes: list[Callable[[str], str] | None] = field(default_factory=list)
    recovery_codes: list[list[str]] = field(default_factory=list)
    record_forms: list[Callable[[str, Record | None], RecordForm | None]] = field(
        default_factory=list
    )
    tables: list[tuple[str, list[str], list[list[str]]]] = field(default_factory=list)

    def __post_init__(self) -> None:
        super().__init__(None)

    def ask_passphrase(self, label: str, retry: bool) -> str | None:
        self.asked.append((label, retry))
        return self.passphrases.pop(0) if self.passphrases else None

    def ask_fields(self, title: str, fields: list[Field], note: str = "") -> dict[str, str] | None:
        return self.fields.pop(0) if self.fields else None

    def ask_new_passphrase(self, title: str) -> str | None:
        return self.new_passphrases.pop(0) if self.new_passphrases else None

    def choose(self, title: str, label: str, options: list[str]) -> str | None:
        return self.choices.pop(0) if self.choices else None

    def confirm(self, title: str, text: str) -> bool:
        return self.confirms.pop(0) if self.confirms else False

    def info(self, title: str, text: str) -> None:
        self.infos.append(text)

    def error(self, text: str) -> None:
        self.errors.append(text)

    def result(self, title: str, body: str, secret: str | None = None) -> None:
        self.results.append((title, body, secret))

    def help(self, topic: str) -> None:
        self.helped.append(topic)

    def ask_factors(self, policy: UnlockPolicy, problem: str) -> FactorAnswer | None:
        self.factor_asks.append((policy, problem))
        return self.factor_answers.pop(0) if self.factor_answers else None

    def ask_split(self) -> SplitAnswer | None:
        return self.splits.pop(0) if self.splits else None

    def ask_totp(self, enrollment: TotpEnrollment) -> str | None:
        code_for = self.totp_codes.pop(0) if self.totp_codes else None
        return code_for(enrollment.secret) if code_for else None

    def show_recovery_codes(self, codes: list[str]) -> None:
        self.recovery_codes.append(codes)

    def ask_record(self, name: str, record: Record | None, tools: RecordTools) -> RecordForm | None:
        answer = self.record_forms.pop(0) if self.record_forms else None
        form = answer(name, record) if answer else None
        if form is not None:
            tools[2](form)
        return form

    def show_table(self, title: str, headers: list[str], rows: list[list[str]]) -> None:
        self.tables.append((title, headers, rows))

    def open_file(self, title: str) -> Path | None:
        return self.paths.pop(0) if self.paths else None

    def save_file(self, title: str, suggested: str) -> Path | None:
        return self.open_file(title)

    def open_dir(self, title: str) -> Path | None:
        return self.open_file(title)


def settle(window: MainWindow, qtbot: QtBot) -> None:
    qtbot.waitUntil(lambda: not window.runner.busy, timeout=WAIT_MS)


@pytest.fixture
def dialogs() -> FakeDialogs:
    return FakeDialogs()


def open_window(root: Path, dialogs: FakeDialogs, qtbot: QtBot) -> Iterator[MainWindow]:
    window = MainWindow(root, dialogs)
    qtbot.addWidget(window)
    window.show()
    yield window
    window.runner.wait()
    window.controller.close()
