from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from oyster_pki.domain.journal import JournalEvent
from oyster_pki.domain.vault_backup import BACKUP_STAMP, backup_file_name
from oyster_pki.gui.clipboard import copy_secret
from oyster_pki.gui.dialogs import Field
from oyster_pki.gui.text import vault_facts
from oyster_pki.gui.widgets import Shell

if TYPE_CHECKING:
    from oyster_pki.gui.pages.vault import VaultPage

FACT_HEADERS = ["Property", "Value"]
JOURNAL_HEADERS = ["When", "Action", "Entry", "Detail"]


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime(BACKUP_STAMP)


class VaultCommands:
    """Vault-level button handlers; every vault access goes through the runner."""

    def __init__(self, shell: Shell, page: VaultPage) -> None:
        self.shell = shell
        self.page = page

    def _reload(self, message: str = "") -> None:
        if message:
            self.shell.notify(message)
        self.shell.refresh_all()
        self.unlock()

    def create(self) -> None:
        if self.page.exists or self.shell.controller.vaults():
            self.new_vault()
            return
        secret = self.shell.dialogs.ask_new_passphrase("Create vault")
        if secret is None:
            return

        def done(sealed: list[str]) -> None:
            self._reload(f"Vault created; sealed: {', '.join(sealed) or 'no root keys'}")

        self.shell.runner.run(lambda: self.shell.controller.create_vault(secret), done)

    def new_vault(self) -> None:
        values = self.shell.dialogs.ask_fields(
            "New vault",
            [Field("name", "Vault name", placeholder="passwords")],
            "Each vault has its own passphrase and unlock factors, e.g. one per root CA "
            "or one for team passwords. Use a-z, 0-9 and '-'.",
        )
        secret = self.shell.dialogs.ask_new_passphrase("New vault") if values else None
        if values is None or secret is None:
            return
        name = values["name"].strip()
        self.shell.runner.run(
            lambda: self.shell.controller.create_named_vault(name, secret),
            lambda made: self._switched(f"Vault {made} created"),
        )

    def _switched(self, message: str) -> None:
        self.page.unlocked = False
        self.page.reset_entries()
        self._reload(message)

    def select_vault(self, name: str) -> None:
        if not name or name == self.shell.controller.vault_name:
            return
        self.shell.controller.select_vault(name)
        self.page.unlocked = False
        self.page.reset_entries()
        self.shell.refresh_all()

    def delete_vault(self) -> None:
        name = self.shell.controller.vault_name
        question = f"Shred vault {name} and every entry in it? This cannot be undone."
        if not self.shell.dialogs.confirm("Delete vault", question):
            return

        def done(deleted: str) -> None:
            self.page.unlocked = False
            self.page.reset_entries()
            self.shell.refresh_all()
            self.shell.notify(f"Vault {deleted} shredded")

        self.shell.runner.run(self.shell.controller.delete_vault, done)

    def backup(self) -> None:
        name = self.shell.controller.vault_name
        target = self.shell.dialogs.save_file("Back up vault", backup_file_name(name, _stamp()))
        if target is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.vault_backup(target),
            lambda info: self.shell.notify(f"Vault {name} backed up to {info.path}"),
        )

    def restore(self) -> None:
        source = self.shell.dialogs.open_file("Restore a vault backup")
        if source is None:
            return
        values = self.shell.dialogs.ask_fields(
            "Restore vault",
            [Field("name", "Restore as", placeholder="same name as in the backup")],
            "The backup becomes a new vault; an existing vault is never replaced. "
            "It opens with the passphrase and unlock factors it had when it was backed up.",
        )
        if values is None:
            return
        name = values["name"].strip() or None
        self.shell.runner.run(
            lambda: self.shell.controller.vault_restore(source, name),
            lambda made: self._switched(f"Vault {made} restored"),
        )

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

    def show_facts(self) -> None:
        facts = vault_facts(self.shell.controller.vault_status())
        rows = [[key, value] for key, value in facts.items()]
        title = f"Vault {self.shell.controller.vault_name}"
        self.shell.dialogs.show_table(title, FACT_HEADERS, rows)

    def journal(self) -> None:
        def done(events: list[JournalEvent]) -> None:
            rows = [
                [e.at[:19].replace("T", " "), e.action.value, e.entry, e.detail] for e in events
            ]
            title = f"Journal of vault {self.shell.controller.vault_name}"
            self.shell.dialogs.show_table(title, JOURNAL_HEADERS, rows)

        self.shell.runner.run(self.shell.controller.vault_journal, done)
