from __future__ import annotations

from pathlib import Path

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.facade.vault_security import FactorAnswer


class FactorModal(ModalScreen[FactorAnswer | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, policy: UnlockPolicy, problem: str) -> None:
        super().__init__()
        self.policy = policy
        self.problem = problem

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog wide"):
            yield Label("Unlock vault", classes="title")
            if self.problem:
                yield Static(self.problem, classes="error", markup=False)
            if self.policy.split:
                total = len(self.policy.custodians)
                need = f"Any {self.policy.threshold} of {total} custodians"
                hint = f"{need}; leave absent ones empty."
                yield Static(hint, classes="dim")
                for index, name in enumerate(self.policy.custodians):
                    yield Label(name)
                    yield Input(password=True, id=f"custodian-{index}")
            else:
                yield Label("Vault passphrase")
                yield Input(password=True, id="passphrase")
            if self.policy.key_file_id:
                yield Label("Key file path")
                yield Input(placeholder="/media/usb/oyster-vault.oysterkey", id="key-file")
            if self.policy.totp:
                yield Label("Authenticator or recovery code")
                yield Input(id="code")
            with Horizontal(classes="buttons"):
                yield Button("Unlock", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query(Input).first().focus()

    def _value(self, selector: str) -> str:
        found = self.query(selector)
        return found.first(Input).value if found else ""

    def answer(self) -> FactorAnswer:
        custodians = {
            name: self._value(f"#custodian-{index}")
            for index, name in enumerate(self.policy.custodians)
        }
        key_file = self._value("#key-file").strip()
        return FactorAnswer(
            passphrase=self._value("#passphrase"),
            custodians=custodians,
            key_file=Path(key_file).expanduser() if key_file else None,
            code=self._value("#code"),
        )

    def on_input_submitted(self) -> None:
        self.dismiss(self.answer())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(self.answer() if event.button.id == "ok" else None)

    def action_cancel(self) -> None:
        self.dismiss(None)
