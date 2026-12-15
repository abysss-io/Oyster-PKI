from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.domain.records import Record
from oyster_pki.facade.vault_records import RecordForm
from oyster_pki.gui.clipboard import copy_secret
from oyster_pki.gui.record_types import RecordTools
from oyster_pki.gui.widgets import Shell

if TYPE_CHECKING:
    from oyster_pki.gui.pages.vault import VaultPage

SAFE_URL_SCHEMES = ("https", "http")


class RecordCommands:
    """Record-level handlers: edit, copy, open, attachments and history."""

    def __init__(self, shell: Shell, page: VaultPage) -> None:
        self.shell = shell
        self.page = page

    def _tools(self) -> RecordTools:
        controller = self.shell.controller
        return controller.generate_password, controller.password_strength, controller.check_record

    def _save(self, form: RecordForm | None) -> None:
        if form is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.save_record_form(form),
            lambda _: self.page.after_change(f"Saved {form.name}", form.name),
        )

    def new_record(self) -> None:
        group = self.page.browser.group()
        prefix = f"{group}/" if group else ""
        self._save(self.shell.dialogs.ask_record(prefix, None, self._tools()))

    def edit_record(self) -> None:
        name = self.page.selected_entry()
        entry = self.page.browser.entry(name) if name else None
        if name is None or entry is None or entry.kind != VaultEntryKind.RECORD:
            return

        def loaded(record: Record) -> None:
            self._save(self.shell.dialogs.ask_record(name, record, self._tools()))

        self.shell.runner.run(lambda: self.shell.controller.record(name), loaded)

    def show_selected(self) -> None:
        name = self.page.selected_entry()
        entry = self.page.browser.entry(name) if name else None
        if name is None or entry is None:
            self.page.detail.clear()
            return
        if entry.kind != VaultEntryKind.RECORD:
            self.page.detail.show_entry(name, entry)
            return
        self.shell.runner.run(
            lambda: self.shell.controller.record(name),
            lambda record: self.page.detail.show_record(name, entry, record),
        )

    def copy_value(self, caption: str, value: str) -> None:
        copy_secret(value)
        self.shell.notify(f"Copied {caption}; the clipboard is cleared in 45 seconds")

    def open_url(self, url: str) -> None:
        target = QUrl.fromUserInput(url)
        if target.scheme() not in SAFE_URL_SCHEMES:
            self.shell.dialogs.error(f"Only web links open from the vault, not {url}")
            return
        QDesktopServices.openUrl(target)

    def attachment(self, what: str, file_name: str) -> None:
        name = self.page.detail.name
        handlers: dict[str, Callable[[str, str], None]] = {
            "add": self._attach,
            "save": self._save_attachment,
            "detach": self._detach,
        }
        if name:
            handlers[what](name, file_name)

    def _attach(self, name: str, _: str) -> None:
        source = self.shell.dialogs.open_file(f"Attach a file to {name}")
        if source is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.attach_file(name, source),
            lambda _: self.page.after_change(f"Attached {source.name}", name),
        )

    def _save_attachment(self, name: str, file_name: str) -> None:
        target = self.shell.dialogs.save_file("Save attachment", file_name)
        if target is None:
            return
        self.shell.runner.run(
            lambda: self.shell.controller.save_attachment(name, file_name, target),
            lambda path: self.shell.notify(f"Decrypted {file_name} to {path} (owner-only)"),
        )

    def _detach(self, name: str, file_name: str) -> None:
        question = f"Remove {file_name} from {name}? Older versions in its history keep it."
        if not self.shell.dialogs.confirm("Remove attachment", question):
            return
        self.shell.runner.run(
            lambda: self.shell.controller.detach_file(name, file_name),
            lambda _: self.page.after_change(f"Removed {file_name}", name),
        )

    def revision(self, what: str, position: int) -> None:
        name = self.page.detail.name
        if what == "view":
            self.shell.runner.run(
                lambda: self.shell.controller.record_revision(name, position),
                lambda record: self._show_revision(name, position, record),
            )
            return
        question = f"Restore version #{position + 1} of {name}? The current one is kept."
        if not self.shell.dialogs.confirm("Restore", question):
            return
        self.shell.runner.run(
            lambda: self.shell.controller.restore_record(name, position),
            lambda _: self.page.after_change(f"Restored {name} to #{position + 1}", name),
        )

    def _show_revision(self, name: str, position: int, record: Record) -> None:
        rows = [
            ["Username", record.username],
            ["URL", record.url],
            ["Tags", ", ".join(record.tags)],
            ["Attachments", ", ".join(a.name for a in record.attachments)],
            ["Notes", record.notes],
        ]
        title = f"{name} · version #{position + 1} (password not shown)"
        self.shell.dialogs.show_table(title, ["Field", "Value"], rows)
