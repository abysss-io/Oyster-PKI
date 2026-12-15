from __future__ import annotations

from typing import TYPE_CHECKING

from oyster_pki.domain.constants import StartTls
from oyster_pki.domain.inspect import CertInfo
from oyster_pki.facade.analyse_actions import FileForm, RemoteForm
from oyster_pki.facade.analyse_text import csr_lines
from oyster_pki.features.analyse.local import CsrInfo
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.gui.clipboard import copy_text
from oyster_pki.gui.widgets import Shell, selected

if TYPE_CHECKING:
    from oyster_pki.gui.pages.analyse import AnalysePage

PEM_SUFFIX = ".pem"


class AnalyseCommands:
    """Button handlers of the Analyse page: every job runs off the UI thread."""

    def __init__(self, shell: Shell, page: AnalysePage) -> None:
        self.shell = shell
        self.page = page

    def run_remote(self) -> None:
        page = self.page
        if not page.address.text().strip():
            self.shell.dialogs.error("Enter a host name, host:port or URL to analyse")
            return
        form = RemoteForm(
            address=page.address.text(),
            port=page.port.value() or None,
            starttls=StartTls(selected(page.starttls) or StartTls.NONE.value),
            sni=page.sni.text(),
            use_system=page.system.isChecked(),
            deep=page.deep.isChecked(),
            revocation=page.revocation.isChecked(),
            http=page.http.isChecked(),
        )
        self.shell.notify(f"Connecting to {form.address.strip()}…")
        self.shell.runner.run(lambda: self.shell.controller.analyse_remote(form), self._shown)

    def run_file(self) -> None:
        path = self.shell.dialogs.open_file("Certificate, chain, key, PKCS#12 or CSR")
        if path is None:
            return
        page = self.page
        form = FileForm(
            path, page.host.text(), page.password.text(), page.file_revocation.isChecked()
        )
        self.shell.runner.run(lambda: self.shell.controller.analyse_file(form), self._file_shown)

    def _shown(self, report: AnalysisReport) -> None:
        self.page.show_report(report)
        self.shell.notify(f"Analysed {report.source}")

    def _file_shown(self, result: tuple[AnalysisReport, CsrInfo | None]) -> None:
        report, csr = result
        self.page.show_report(report, csr_lines(csr) if csr else None)
        self.shell.notify(f"Analysed {report.source}")

    def copy_pem(self, caption: str, value: str) -> None:
        copy_text(value)
        self.shell.notify(f"Copied the {caption} PEM")

    def save_pem(self, info: CertInfo) -> None:
        name = "".join(c if c.isalnum() or c in "-." else "-" for c in info.common_name)
        target = self.shell.dialogs.save_file(
            "Save certificate", f"{name or 'certificate'}{PEM_SUFFIX}"
        )
        if target is None:
            return
        target.write_text(info.pem, encoding="ascii")
        self.shell.notify(f"Saved {target}")
