from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from oyster_pki.gui.clipboard import copy_secret
from oyster_pki.gui.dialogs import Field
from oyster_pki.gui.widgets import Shell

if TYPE_CHECKING:
    from oyster_pki.gui.pages.vault import VaultPage


class VaultCommands:
    """Button handlers of the vault page; every vault access goes through the runner."""

    def __init__(self, shell: Shell, page: VaultPage) -> None:
        self.shell = shell
        self.page = page

    def _reload(self, message: str = "") -> None:
        if message:
            self.shell.notify(message)
        self.shell.refresh_all()
        self.unlock()

    def create(self) -> None:
        secret = self.shell.dialogs.ask_new_passphrase("Create vault")
        if secret is None:
            return

        def done(sealed: list[str]) -> None:
            self._reload(f"Vault created; sealed: {', '.join(sealed) or 'no root keys'}")

        self.shell.runner.run(lambda: self.shell.controller.create_vault(secret), done)

    def unlock(self) -> None:
        self.shell.runner.run(self.shell.controller.vault_view, self.page.show_entries)

    def add_file(self) -> None:
        source = self.shell.dialogs.open_file("Add a file to the vault")
        if source is None:
            return
        values = self.shell.dialogs.ask_fields(
            "Add file", [Field("name", "Entry name", default=source.name)], f"From {source}"
        )
        if values is None:
            return
        wipe = self.shell.dialogs.confirm(
            "Add file", f"Overwrite and delete the original {source.name} once it is stored?"
        )
        name = values["name"].strip()
        self.shell.runner.run(
            lambda: self.shell.controller.vault_put_file(source, name, wipe),
            lambda stored: self._reload(f"Stored {stored}"),
        )

    def add_secret(self) -> None:
        fields = [
            Field("name", "Entry name", placeholder="ci/deploy-token"),
            Field("secret", "Secret", secret=True),
        ]
        values = self.shell.dialogs.ask_fields("Add secret", fields)
        if values is None:
            return
        name, secret = values["name"].strip(), values["secret"]
        self.shell.runner.run(
            lambda: self.shell.controller.vault_put_secret(name, secret),
            lambda _: self._reload(f"Stored {name}"),
        )

    def extract(self) -> None:
        name = self.page.selected_entry()
        target = self.shell.dialogs.save_file("Extract", Path(name).name) if name else None
        if name is None or target is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.vault_extract(name, target, overwrite=True),
            lambda path: self.shell.notify(f"Decrypted {name} to {path} (owner-only)"),
        )

    def copy(self) -> None:
        name = self.page.selected_entry()
        if name is None:
            return

        def done(text: str) -> None:
            copy_secret(text)
            self.shell.notify(f"Copied {name}; the clipboard is cleared in 45 seconds")

        self.shell.runner.run(lambda: self.shell.controller.vault_secret_text(name), done)

    def remove(self) -> None:
        name = self.page.selected_entry()
        question = f"Remove {name} from the vault and overwrite its ciphertext?"
        if name is None or not self.shell.dialogs.confirm("Remove", question):
            return
        self.shell.runner.run(
            lambda: self.shell.controller.vault_remove(name),
            lambda _: self._reload(f"Removed {name}"),
        )

    def check(self) -> None:
        def done(problems: list[str]) -> None:
            if problems:
                self.shell.dialogs.error("\n".join(problems))
            else:
                self.shell.dialogs.info("Vault check", "Every entry decrypted and matched.")

        self.shell.runner.run(self.shell.controller.vault_check, done)

    def seal_roots(self) -> None:
        def done(sealed: list[str]) -> None:
            self._reload(f"Sealed: {', '.join(sealed)}" if sealed else "No unsealed root keys")

        self.shell.runner.run(self.shell.controller.seal_all_roots, done)
