from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices

from oyster_pki.domain.constants import KeyProtection, RevocationReason
from oyster_pki.features.export.bundles import ExportResult
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.lifecycle.verify import VerifyReport
from oyster_pki.gui.text import export_text
from oyster_pki.gui.widgets import Shell

if TYPE_CHECKING:
    from oyster_pki.gui.pages.certificates import CertificatesPage


class CertActions:
    """The action buttons of the certificates page."""

    def __init__(self, shell: Shell, page: CertificatesPage) -> None:
        self.shell = shell
        self.page = page

    def trigger(self, key: str, slug: str | None) -> None:
        if slug is not None:
            getattr(self, f"do_{key}")(slug)

    def _changed(self, message: str) -> None:
        self.shell.notify(message)
        self.shell.refresh_all()

    def do_export(self, slug: str) -> None:
        def done(result: ExportResult) -> None:
            self.shell.dialogs.result(f"Exported {slug}", export_text(result, []), result.password)

        self.shell.runner.run(lambda: self.shell.controller.export(slug), done)

    def do_renew(self, slug: str) -> None:
        question = f"Issue a new certificate for {slug} with the same key and names?"
        if not self.shell.dialogs.confirm("Renew", question):
            return

        def done(record: CertRecord) -> None:
            self._changed(f"Renewed {record.slug} until {record.not_after[:10]}")

        self.shell.runner.run(lambda: self.shell.controller.renew(slug), done)

    def do_verify(self, slug: str) -> None:
        def done(report: VerifyReport) -> None:
            if report.ok:
                self.shell.dialogs.info("Verify", f"The chain of {slug} is valid.")
            else:
                self.shell.dialogs.error("\n".join(report.problems))

        self.shell.runner.run(lambda: self.shell.controller.verify(slug), done)

    def do_default(self, slug: str) -> None:
        def done(key: str) -> None:
            self._changed(f"{slug} is now the default {key.replace('_', ' ')}")

        self.shell.runner.run(lambda: self.shell.controller.use_default(slug), done)

    def do_sub_ca(self, slug: str) -> None:
        self.shell.start_new_ca(slug)

    def do_seal(self, slug: str) -> None:
        controller = self.shell.controller
        sealed = controller.workspace.record(slug).key_protection == KeyProtection.VAULT
        into = None if sealed else self.pick_vault(f"Seal the key of {slug} in which vault?")
        if not sealed and into is None:
            return
        self.shell.runner.run(lambda: controller.toggle_seal(slug, into), self._changed)

    def pick_vault(self, question: str) -> str | None:
        names = self.shell.controller.vaults()
        if len(names) <= 1:
            return names[0] if names else None
        return self.shell.dialogs.choose("Choose vault", question, names)

    def do_folder(self, slug: str) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.shell.controller.export_folder(slug))))

    def do_revoke(self, slug: str) -> None:
        reasons = [reason.value for reason in RevocationReason]
        chosen = self.shell.dialogs.choose("Revoke", f"Why is {slug} revoked?", reasons)
        if chosen is None:
            return
        if not self.shell.dialogs.confirm("Revoke", f"Revoke {slug}? This cannot be undone."):
            return

        def done(record: CertRecord) -> None:
            self._changed(f"Revoked {record.slug}; CRL updated")

        reason = RevocationReason(chosen)
        self.shell.runner.run(lambda: self.shell.controller.revoke(slug, reason), done)
